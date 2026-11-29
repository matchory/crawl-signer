// Command crawl-signer is Envoy's external processor for a crawl gateway: it
// enforces request rules and robots.txt, and signs what it lets through with
// Web Bot Auth. See https://github.com/matchory/crawl-signer.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/directory"
	"github.com/matchory/crawl-signer/internal/extproc"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/sign"
)

var version = "dev"

func main() {
	path := flag.String("config", "", "path to the JSON config file")
	check := flag.Bool("healthcheck", false,
		"ask the running crawl-signer whether it serves, and exit 0 if it does")
	flag.Parse()
	var err error
	if *check {
		err = healthcheck(*path)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err = run(ctx, *path)
		stop()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "crawl-signer:", err)
		os.Exit(1)
	}
}

// healthcheck asks the crawl-signer that path configures, over its socket,
// whether it serves: a probe for a container without a shell.
func healthcheck(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient("unix://"+cfg.Listen,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return err
	}
	if s := resp.GetStatus(); s != healthpb.HealthCheckResponse_SERVING {
		return fmt.Errorf("health: %s", s)
	}
	return nil
}

// run serves until ctx ends, then stops gracefully.
func run(ctx context.Context, path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	m := metrics.New(reg)
	m.BuildInfo(version)

	backend, pub, keyid, err := signingBackend(ctx, cfg.SigningKey)
	if err != nil {
		return err
	}
	backend = logged(m.Backend(backend), "signing_key")

	signer := sign.NewSigner(
		backend,
		sign.Agent{URL: cfg.SignatureAgent},
		keyid,
		time.Now,
	)
	cache := robots.NewCache(
		m.Fetcher(&robots.HTTPFetcher{
			Socket:        cfg.EnvoySocket,
			SchemeHeader:  cfg.SchemeHeader,
			RefusalHeader: cfg.RefusalHeader,
		}),
		cfg.RobotsAgent,
		cfg.RobotsCacheBytes,
		time.Now,
	)
	pacer := robots.NewPacer(
		cache.Delay,
		time.Duration(cfg.MaxCrawlDelaySeconds)*time.Second,
		time.Duration(cfg.MaxRetryAfterSeconds)*time.Second,
		time.Now,
	)
	m.Cache(cache)

	srv := extproc.New(extproc.Options{
		KeyID:                keyid,
		UserAgent:            cfg.UserAgent,
		From:                 cfg.From,
		SchemeHeader:         cfg.SchemeHeader,
		RefusalHeader:        cfg.RefusalHeader,
		SkipRobotsTxt:        cfg.SkipRobotsTxt,
		AllowInternalTargets: cfg.AllowInternalTargets,
	}, cache, pacer, signer)
	srv.Count = m.Verdict

	if err := os.Remove(cfg.Listen); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "unix", cfg.Listen)
	if err != nil {
		return err
	}
	// Envoy connects as another user that shares the socket's group.
	//nolint:gosec // G302: a socket needs write permission to be connected to.
	if err := os.Chmod(cfg.Listen, 0o660); err != nil {
		return err
	}

	g := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(g, srv)
	// Serving once it gets here: the key or Transit answered, so a request
	// can be signed.
	hs := health.NewServer()
	healthpb.RegisterHealthServer(g, hs)
	errc := make(chan error, 3)
	go func() { errc <- g.Serve(lis) }()

	var dirSrv *http.Server
	if cfg.DirectoryListen != "" {
		dirSrv, err = directoryServer(
			ctx,
			cfg,
			directory.Key{Backend: backend, Public: pub},
			m,
		)
		if err != nil {
			g.Stop()
			return err
		}
		go func() { errc <- fmt.Errorf("directory: %w", dirSrv.ListenAndServe()) }()
	}

	var metricsSrv *http.Server
	if cfg.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		metricsSrv = httpServer(cfg.MetricsListen, mux)
		go func() { errc <- fmt.Errorf("metrics: %w", metricsSrv.ListenAndServe()) }()
	}
	slog.Info("crawl-signer started", "version", version, "listen", cfg.Listen, "keyid", keyid)

	select {
	case err := <-errc:
		g.Stop()
		return err
	case <-ctx.Done():
	}
	slog.Info("crawl-signer stopping")
	hs.Shutdown()
	if metricsSrv != nil {
		metricsSrv.Close()
	}
	if dirSrv != nil {
		dirSrv.Close()
	}
	// A stream lasts until the origin's response headers arrive, which can
	// take up to the route timeout. Waiting that long would refuse every new
	// request meanwhile, since the stopped server takes no new streams, so a
	// slow origin's response turns into a 500 instead; envoy-interface.md
	// says so.
	t := time.AfterFunc(10*time.Second, g.Stop)
	defer t.Stop()
	g.GracefulStop()
	return nil
}

// directoryServer returns the key directory's server on directory_listen,
// listing the signing key and the published keys.
func directoryServer(
	ctx context.Context,
	cfg config.Config,
	signing directory.Key,
	m *metrics.Metrics,
) (*http.Server, error) {
	keys, err := directoryKeys(ctx, signing, cfg.PublishedKeys, m)
	if err != nil {
		return nil, err
	}

	d, err := directory.New(keys, cfg.SignatureAgent, time.Now)
	if err != nil {
		return nil, err
	}

	return httpServer(cfg.DirectoryListen, d), nil
}

// httpServer serves the metrics or the key directory: small answers to GET,
// so every phase of a connection has a short limit and an idle one is
// closed.
func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

// directoryKeys returns the signing key and the published keys, opened, in
// the order the directory lists them. A published key may not be the
// signing key or another published key: the directory would list it twice.
func directoryKeys(
	ctx context.Context,
	signing directory.Key,
	published []config.SigningKey,
	m *metrics.Metrics,
) ([]directory.Key, error) {
	keys := []directory.Key{signing}
	seen := map[string]bool{sign.Thumbprint(signing.Public): true}

	for i, k := range published {
		b, pub, keyid, err := signingBackend(ctx, k)
		if err != nil {
			return nil, fmt.Errorf("published_keys[%d]: %w", i, err)
		}

		if seen[keyid] {
			return nil, fmt.Errorf("published_keys[%d]: keyid %s is listed already", i, keyid)
		}

		seen[keyid] = true
		keys = append(keys, directory.Key{
			Backend: logged(m.Backend(b), fmt.Sprintf("published_keys[%d]", i)),
			Public:  pub,
		})
	}

	return keys, nil
}

// signingBackend opens the configured key and returns it with its public
// key and keyid. The keyid must be the public key's thumbprint, so the
// published key directory and the signatures cannot disagree: it is computed
// for a private key when not configured, and a Transit key's public key is
// read from Transit to check it.
func signingBackend(
	ctx context.Context,
	k config.SigningKey,
) (sign.Backend, ed25519.PublicKey, string, error) {
	if t := k.Transit; t != nil {
		var token string

		if t.Token != nil {
			b, err := t.Token.Read()
			if err != nil {
				return nil, nil, "", fmt.Errorf("signing_key.transit.token: %w", err)
			}

			token = strings.TrimSpace(string(b))
		}

		tr, err := sign.NewTransit(t.Address, t.Mount, t.Key, t.Version, token)
		if err != nil {
			return nil, nil, "", err
		}
		if t.Token != nil {
			tr.TokenSource = func() (string, error) {
				b, err := t.Token.Read()
				return string(b), err
			}
		}

		pub, err := tr.PublicKey(ctx)
		if err != nil {
			return nil, nil, "", fmt.Errorf("signing_key.transit: %w", err)
		}

		if keyid := sign.Thumbprint(pub); keyid != k.KeyID {
			return nil, nil, "", fmt.Errorf(
				"signing_key.keyid is %s, but the Transit key's thumbprint is %s",
				k.KeyID,
				keyid,
			)
		}

		return sign.Verified(tr, pub), pub, k.KeyID, nil
	}

	b, err := k.PrivateKey.Read()
	if err != nil {
		return nil, nil, "", fmt.Errorf("signing_key.private_key: %w", err)
	}

	key, err := sign.NewLocalKey(b)
	if err != nil {
		return nil, nil, "", err
	}

	keyid := sign.Thumbprint(key.Public())
	if k.KeyID != "" && k.KeyID != keyid {
		return nil, nil, "", fmt.Errorf(
			"signing_key.keyid is %s, but the private key's thumbprint is %s",
			k.KeyID,
			keyid,
		)
	}

	return key, key.Public(), keyid, nil
}
