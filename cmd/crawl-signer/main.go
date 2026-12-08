// Command crawl-signer is Envoy's external processor for a crawl gateway: it
// enforces request rules and robots.txt, and signs what it lets through with
// Web Bot Auth. See https://github.com/matchory/crawl-signer.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"sync/atomic"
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
	"github.com/matchory/crawl-signer/internal/envoycheck"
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
	socket := flag.String("socket", "",
		"with -healthcheck or -refresh-robots, the socket to ask, instead of the one the config "+
			"file names as listen")
	refresh := flag.String("refresh-robots", "",
		"ask the running crawl-signer to fetch an origin's robots.txt again, such as "+
			"https://example.com, or with '*' every cached one at its origin's next request")
	envoy := flag.String("check-envoy", "",
		"check a running Envoy's configuration, from its admin socket or a saved /config_dump, "+
			"against what crawl-signer relies on, and exit 0 if it meets it")
	flag.Parse()
	var err error
	switch {
	case *check:
		err = healthcheck(*path, *socket)
	case *envoy != "":
		err = checkEnvoy(*path, *envoy, os.Stdout)
	// Also with an empty origin, as from a script's unset variable: starting
	// a second crawl-signer instead would take the running one's socket.
	case given("refresh-robots"):
		err = refreshRobots(*path, *socket, *refresh)
	default:
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		err = run(ctx, *path, signals())
		stop()
	}
	if err != nil {
		// With log_format json, whatever reads the log gets this line as
		// JSON too.
		if _, ok := slog.Default().Handler().(*slog.JSONHandler); ok {
			slog.Error("crawl-signer stopped", "err", err)
		} else {
			fmt.Fprintln(os.Stderr, "crawl-signer:", err)
		}
		os.Exit(1)
	}
}

// given reports whether the flag name was set on the command line.
func given(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == name })

	return set
}

// signals returns each SIGHUP and SIGUSR1 as it arrives. Each waits in a
// buffer of its own: in a shared one, a SIGHUP that arrives while a SIGUSR1
// waits would be dropped, and the keys not read again.
func signals() <-chan os.Signal {
	out := make(chan os.Signal)
	for _, sig := range []os.Signal{syscall.SIGHUP, syscall.SIGUSR1} {
		c := make(chan os.Signal, 1)
		signal.Notify(c, sig)
		go func() {
			for s := range c {
				out <- s
			}
		}()
	}

	return out
}

// healthcheck asks the crawl-signer that listens on socket, or the one that
// path configures, whether it serves: a probe for a container without a
// shell. With socket it reads no file, so a configuration that was changed
// and no longer parses doesn't fail the probe of a crawl-signer that still
// serves with the one it started with.
func healthcheck(path, socket string) error {
	conn, err := dial(path, socket)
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

// dial returns a connection to the crawl-signer that listens on socket, or,
// without one, to the one the configuration at path names.
func dial(path, socket string) (*grpc.ClientConn, error) {
	if socket == "" {
		cfg, err := config.Load(path)
		if err != nil {
			return nil, err
		}
		socket = cfg.Listen
	}

	return grpc.NewClient(
		"unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
}

// checkEnvoy prints where the configuration of the Envoy at source, its
// admin socket or a file with its /config_dump, differs from what the
// guarantees rely on (E1), for the crawl-signer that path configures.
func checkEnvoy(path, source string, out io.Writer) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	dump, err := configDump(source)
	if err != nil {
		return err
	}
	findings, err := envoycheck.Check(dump, envoycheck.Options{
		SchemeHeader: cfg.SchemeHeader,
		Robots:       !cfg.SkipRobotsTxt,
	})
	if err != nil {
		return err
	}
	for _, f := range findings {
		fmt.Fprintln(out, f)
	}
	if len(findings) > 0 {
		return fmt.Errorf(
			"the Envoy configuration lacks what crawl-signer relies on: %d findings",
			len(findings),
		)
	}
	fmt.Fprintln(out, "Envoy's static configuration has everything crawl-signer relies on")

	return nil
}

// configDump reads Envoy's /config_dump from its admin socket, or from a
// file it was saved to.
func configDump(source string) ([]byte, error) {
	fi, err := os.Stat(source)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return os.ReadFile(source)
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", source)
			},
		},
	}
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"http://envoy/config_dump",
		http.NoBody,
	)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the Envoy admin interface answered %s", resp.Status)
	}

	return io.ReadAll(resp.Body)
}

// swapServer hands each new stream to the current Server, which a reload
// replaces. A stream in flight keeps the one it started with.
type swapServer struct {
	extprocv3.UnimplementedExternalProcessorServer

	cur atomic.Pointer[extproc.Server]
}

func (s *swapServer) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	return s.cur.Load().Process(stream)
}

// swapDirectory serves the current key directory, which a reload replaces.
type swapDirectory struct {
	cur atomic.Pointer[directory.Directory]
}

func (s *swapDirectory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.cur.Load().ServeHTTP(w, r)
}

// keyed is what depends on the keys, and a reload builds again: the Server
// that signs with the signing key, and the key directory.
type keyed struct {
	srv   *extproc.Server
	dir   *directory.Directory // nil without directory_listen
	keyid string
}

// run serves until ctx ends, then stops gracefully. A signal on reload
// makes it read the keys again.
func run(ctx context.Context, path string, reload <-chan os.Signal) error {
	// Before the files are read, so a change while crawl-signer starts is
	// found at the first tick.
	seen := fingerprint(path, config.Config{})
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.LogFormat == config.LogJSON {
		slog.SetDefault(jsonLogger(os.Stderr))
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	m := metrics.New(reg)
	m.BuildInfo(version)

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

	// Before listen, which would take over the socket of a process that
	// holds the lock.
	st, err := openState(cfg, cache, pacer, m, time.Now)
	if err != nil {
		return err
	}
	stopState := st.start(ctx)
	// On every return but the graceful one, which writes clean first, the
	// file is left as after a crash.
	defer stopState(false)

	build := func(cfg config.Config) (keyed, error) { return withKeys(ctx, cfg, m, cache, pacer) }
	k, err := build(cfg)
	if err != nil {
		return err
	}
	srv, dir := &swapServer{}, &swapDirectory{}
	srv.cur.Store(k.srv)
	dir.cur.Store(k.dir)

	lis, err := listen(ctx, cfg.Listen)
	if err != nil {
		return err
	}

	g := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(g, srv)
	// Serving once it gets here: the key or Transit answered, so a request
	// can be signed.
	hs := health.NewServer()
	healthpb.RegisterHealthServer(g, hs)
	again := refresher{cache: cache, pacer: pacer, off: cfg.SkipRobotsTxt}
	g.RegisterService(&robotsService, again)
	errc := make(chan error, 4)
	go func() { errc <- g.Serve(lis) }()

	var dirSrv *http.Server
	if cfg.DirectoryListen != "" {
		dirSrv = httpServer(cfg.DirectoryListen, dir)
		go func() { errc <- fmt.Errorf("directory: %w", dirSrv.ListenAndServe()) }()
	}

	var metricsSrv, adminSrv *http.Server
	if cfg.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		metricsSrv = httpServer(cfg.MetricsListen, mux)
		go func() { errc <- fmt.Errorf("metrics: %w", metricsSrv.ListenAndServe()) }()
	}
	if cfg.AdminListen != "" {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
		mux.Handle("/robots/refresh", again)
		adminSrv = httpServer(cfg.AdminListen, mux)
		go func() { errc <- fmt.Errorf("admin: %w", adminSrv.ListenAndServe()) }()
	}
	slog.Info("crawl-signer started", "version", version, "listen", cfg.Listen, "keyid", k.keyid)

	r := &reloader{
		path: path, cfg: cfg, build: build, srv: srv, dir: dir, count: m.Reload, seen: seen,
	}
	var tick <-chan time.Time
	if cfg.ReloadIntervalSeconds > 0 {
		t := time.NewTicker(time.Duration(cfg.ReloadIntervalSeconds) * reloadUnit)
		defer t.Stop()
		tick = t.C
	}
	expire := func() {
		if err := again.refresh(ctx, allOrigins); err != nil {
			slog.Warn("SIGUSR1 makes no robots.txt due", "err", err)
		}
	}
	if err := serve(ctx, errc, reload, tick, r, expire); err != nil {
		g.Stop()
		return err
	}
	slog.Info("crawl-signer stopping")
	hs.Shutdown()
	if metricsSrv != nil {
		metricsSrv.Close()
	}
	if adminSrv != nil {
		adminSrv.Close()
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
	stopState(true)
	return nil
}

// listen returns a listener on the Unix socket at path, replacing a socket
// an earlier run left there.
func listen(ctx context.Context, path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	lis, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	// Envoy connects as another user that shares the socket's group.
	//nolint:gosec // G302: a socket needs write permission to be connected to.
	if err := os.Chmod(path, 0o660); err != nil {
		return nil, err
	}

	return lis, nil
}

// withKeys opens cfg's signing key and published keys and returns what
// signs and publishes with them. The cache and the pacer stay: what
// crawl-signer knows about origins doesn't depend on the key.
func withKeys(
	ctx context.Context,
	cfg config.Config,
	m *metrics.Metrics,
	cache *robots.Cache,
	pacer *robots.Pacer,
) (keyed, error) {
	backend, pub, keyid, err := signingBackend(ctx, cfg.SigningKey)
	if err != nil {
		return keyed{}, err
	}
	backend = sign.Breaker(logged(m.Backend(backend), "signing_key"), time.Now)

	k := keyed{keyid: keyid}
	if cfg.DirectoryListen != "" {
		keys, err := directoryKeys(
			ctx,
			directory.Key{Backend: backend, Public: pub},
			cfg.PublishedKeys,
			m,
		)
		if err != nil {
			return keyed{}, err
		}

		if k.dir, err = directory.New(keys, cfg.SignatureAgent, time.Now); err != nil {
			return keyed{}, err
		}
	}

	k.srv = extproc.New(extproc.Options{
		KeyID:                keyid,
		UserAgent:            cfg.UserAgent,
		From:                 cfg.From,
		SchemeHeader:         cfg.SchemeHeader,
		RefusalHeader:        cfg.RefusalHeader,
		SkipRobotsTxt:        cfg.SkipRobotsTxt,
		AllowInternalTargets: cfg.AllowInternalTargets,
	}, cache, extproc.Local(pacer), sign.NewSigner(backend, signatureAgent(cfg), signatureCover(cfg), keyid, time.Now))
	k.srv.Count = m.Verdict

	return k, nil
}

// reloadUnit is the unit of reload_interval_seconds; tests shorten it.
var reloadUnit = time.Second

// serve waits until ctx ends, and returns nil, or until a server fails, and
// returns why. Meanwhile it reloads the keys on a signal, and on a tick when
// a file changed or the last reload failed: what failed it, such as a
// Transit that didn't answer, may have passed. On SIGUSR1 it calls expire.
func serve(
	ctx context.Context,
	errc <-chan error,
	reload <-chan os.Signal,
	tick <-chan time.Time,
	r *reloader,
	expire func(),
) error {
	for {
		select {
		case err := <-errc:
			return err
		case sig := <-reload:
			if sig == syscall.SIGUSR1 {
				expire()
			} else {
				r.reload(false)
			}
		case <-tick:
			if changed := fingerprint(r.path, r.cfg) != r.seen; changed || r.failure != "" {
				r.reload(!changed)
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// reloader replaces the keys of a running crawl-signer.
type reloader struct {
	path  string
	cfg   config.Config
	build func(config.Config) (keyed, error)
	srv   *swapServer
	dir   *swapDirectory
	count func(ok bool)
	// seen is the fingerprint of the files just before the last reload read
	// them, so a tick finds a file that changed since, also during the
	// reload.
	seen [sha256.Size]byte
	// failure is why the last reload failed, "" if it didn't.
	failure string
}

// reload reads the keys again. A retry is a reload no change asked for: it
// logs a failure only when the cause is another than last time, so a
// configuration that stays broken is one line, not one per tick.
func (r *reloader) reload(retry bool) {
	seen := fingerprint(r.path, r.cfg)
	k, err := reloaded(r.path, r.cfg, r.build)
	r.count(err == nil)
	if err != nil {
		if !retry || err.Error() != r.failure {
			slog.Error("reload failed; the running keys and Signature-Agent forms stay", "err", err)
		}
		r.failure = err.Error()
	} else {
		r.failure = ""
		reloadable(&r.cfg, k.cfg)
		r.srv.cur.Store(k.srv)
		r.dir.cur.Store(k.dir)
	}
	r.seen = seen
}

// fingerprint is a digest of what a reload reads from files: the
// configuration at path and the private keys it names, or those cfg names
// while the file doesn't parse. A file that can't be read counts as its
// error, so one that appears later is a change.
func fingerprint(path string, cfg config.Config) [sha256.Size]byte {
	if next, err := config.Load(path); err == nil {
		cfg = next
	}
	names := []string{path}
	for _, k := range append([]config.SigningKey{cfg.SigningKey}, cfg.PublishedKeys...) {
		if k.PrivateKey != nil && k.PrivateKey.Filename != "" {
			names = append(names, k.PrivateKey.Filename)
		}
	}

	h := sha256.New()
	for _, name := range names {
		b, err := os.ReadFile(name)
		fmt.Fprintf(h, "%s\x00%d\x00%v\x00", name, len(b), err)
		h.Write(b)
	}

	return [sha256.Size]byte(h.Sum(nil))
}

// signatureAgent is the Signature-Agent cfg describes: its URL, and the form
// it takes for each host.
func signatureAgent(cfg config.Config) sign.Agent {
	a := sign.Agent{
		URL:        cfg.SignatureAgent,
		Dictionary: cfg.SignatureAgentForm == config.FormDictionary,
		ByHost:     make(map[string]bool, len(cfg.SignatureAgentFormByHost)),
	}
	for host, form := range cfg.SignatureAgentFormByHost {
		a.ByHost[host] = form == config.FormDictionary
	}

	return a
}

// reloadedKeys is the result of a reload: the keys, and the configuration
// they came from.
type reloadedKeys struct {
	keyed

	cfg config.Config
}

// reloadable copies from src to dst the settings a reload applies: the keys,
// and the Signature-Agent form with the hosts that get another.
func reloadable(dst *config.Config, src config.Config) {
	dst.SigningKey, dst.PublishedKeys = src.SigningKey, src.PublishedKeys
	dst.SignatureAgentForm = src.SignatureAgentForm
	dst.SignatureAgentFormByHost = src.SignatureAgentFormByHost
	dst.SignatureComponents, dst.SignatureNonce = src.SignatureComponents, src.SignatureNonce
}

// signatureCover is what cfg has signatures cover beyond the minimum.
func signatureCover(cfg config.Config) sign.Cover {
	return sign.Cover{Components: cfg.SignatureComponents, Nonce: cfg.SignatureNonce}
}

// reloaded reads the configuration at path again, opens its signing_key and
// published_keys, and takes its Signature-Agent forms. Only those apply:
// every other setting stays as cfg, the running configuration, has it. When
// the file or a key is no good, it returns why, and the running keys and
// forms stay.
func reloaded(
	path string,
	cfg config.Config,
	build func(config.Config) (keyed, error),
) (reloadedKeys, error) {
	next, err := config.Load(path)
	if err != nil {
		return reloadedKeys{}, err
	}

	rest := next
	reloadable(&rest, cfg)
	if !reflect.DeepEqual(rest, cfg) {
		slog.Warn(
			"a reload applies the keys and the signature settings only; restart for other changes",
		)
	}

	reloadable(&cfg, next)
	k, err := build(cfg)
	if err != nil {
		return reloadedKeys{}, err
	}
	slog.Info(
		"crawl-signer reloaded its keys and Signature-Agent forms",
		"keyid", k.keyid,
		"signature_components", cfg.SignatureComponents,
		"signature_nonce", cfg.SignatureNonce,
	)

	return reloadedKeys{keyed: k, cfg: cfg}, nil
}

// httpServer serves the metrics, the admin listener or the key directory:
// small answers, the slowest after refreshWait, so every phase of a
// connection has a short limit and an idle one is closed.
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
	keyid, err := sign.Thumbprint(signing.Public)
	if err != nil {
		return nil, err
	}

	keys := []directory.Key{signing}
	seen := map[string]bool{keyid: true}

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

		keyid, err := sign.Thumbprint(pub)
		if err != nil {
			return nil, nil, "", fmt.Errorf("signing_key.transit: %w", err)
		}

		if keyid != k.KeyID {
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

	keyid, err := sign.Thumbprint(key.Public())
	if err != nil {
		return nil, nil, "", fmt.Errorf("signing_key.private_key: %w", err)
	}

	if k.KeyID != "" && k.KeyID != keyid {
		return nil, nil, "", fmt.Errorf(
			"signing_key.keyid is %s, but the private key's thumbprint is %s",
			k.KeyID,
			keyid,
		)
	}

	return key, key.Public(), keyid, nil
}
