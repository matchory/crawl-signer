package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/directory"
	"github.com/matchory/crawl-signer/internal/metrics"
	"github.com/matchory/crawl-signer/internal/sign"
)

// The key from RFC 9421 appendix B.1.4 and its RFC 7638 thumbprint.
const (
	testKey = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----`
	testKeyID = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
)

func TestSigningBackendComputesKeyID(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)

	for _, keyid := range []string{"", testKeyID} {
		_, _, got, err := signingBackend(context.Background(), config.SigningKey{
			KeyID:      keyid,
			PrivateKey: &config.DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_KEY"},
		})
		if err != nil || got != testKeyID {
			t.Errorf("configured keyid %q: got %q, %v", keyid, got, err)
		}
	}
}

// Guards: I3
func TestSigningBackendRefusesAMismatchedKeyID(t *testing.T) {
	_, _, _, err := signingBackend(context.Background(), config.SigningKey{
		KeyID:      "not-the-thumbprint",
		PrivateKey: &config.DataSource{InlineString: testKey},
	})
	if err == nil {
		t.Error("a keyid that is not the key's thumbprint: want error")
	}
}

func TestSigningBackendErrors(t *testing.T) {
	for name, k := range map[string]config.SigningKey{
		"unreadable key": {PrivateKey: &config.DataSource{Filename: t.TempDir() + "/missing"}},
		"not a key":      {PrivateKey: &config.DataSource{InlineString: "nope"}},
		"unset token": {KeyID: "k", Transit: &config.Transit{
			Address: "unix:///run/bao.sock", Key: "k", Version: 1,
			Token: &config.DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_UNSET"},
		}},
	} {
		if _, _, _, err := signingBackend(context.Background(), k); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// transitServer answers a key read with pub as version 1.
func transitServer(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/transit/keys/k" || r.Header.Get("X-Vault-Token") != "s.token" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		w.Write([]byte(`{"data":{"type":"ed25519","keys":{"1":{"public_key":"` +
			base64.StdEncoding.EncodeToString(pub) + `"}}}}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func transitKey(address, keyid string) config.SigningKey {
	return config.SigningKey{KeyID: keyid, Transit: &config.Transit{
		Address: address, Mount: "transit", Key: "k", Version: 1,
		Token: &config.DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_TOKEN"},
	}}
}

func TestSigningBackendTransit(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_TOKEN", "s.token\n")
	pub, _, _ := ed25519.GenerateKey(nil)
	keyid := thumbprint(t, pub)

	b, got, gotID, err := signingBackend(
		context.Background(),
		transitKey(transitServer(t, pub), keyid),
	)
	if err != nil || b == nil || !got.Equal(pub) || gotID != keyid {
		t.Errorf("got %v, %x, %q, %v", b, got, gotID, err)
	}
}

// Guards: I3
func TestSigningBackendRefusesAMismatchedTransitKeyID(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_TOKEN", "s.token")
	pub, _, _ := ed25519.GenerateKey(nil)

	if _, _, _, err := signingBackend(
		context.Background(),
		transitKey(transitServer(t, pub), "other"),
	); err == nil {
		t.Error("a keyid that is not the Transit key's thumbprint: want error")
	}
}

func TestSigningBackendTransitUnreachable(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_TOKEN", "s.token")
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()

	if _, _, _, err := signingBackend(context.Background(), transitKey(srv.URL, "k")); err == nil {
		t.Error("Transit unreachable: want error")
	}
}

// A published key is opened and listed after the signing key; one listed
// twice stops startup.
func TestDirectoryKeys(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	m := metrics.New(prometheus.NewRegistry())
	published := config.SigningKey{
		PrivateKey: &config.DataSource{EnvironmentVariable: "CRAWL_SIGNER_TEST_KEY"},
	}

	other, _, _ := ed25519.GenerateKey(nil)
	keys, err := directoryKeys(context.Background(), directory.Key{Public: other},
		[]config.SigningKey{published}, m)
	if err != nil || len(keys) != 2 || thumbprint(t, keys[1].Public) != testKeyID {
		t.Fatalf("keys %v, %v", keys, err)
	}

	pub := keys[1].Public
	if _, err := directoryKeys(context.Background(), directory.Key{Public: pub},
		[]config.SigningKey{published}, m); err == nil {
		t.Error("the signing key published again")
	}
	if _, err := directoryKeys(context.Background(), directory.Key{Public: other},
		[]config.SigningKey{published, published}, m); err == nil {
		t.Error("a key published twice")
	}
}

// started runs crawl-signer with a configuration that has signingKey as its
// signing_key and returns a connection to its socket, the config's path and
// the channel a reload is asked on. A send on it returns once run has taken
// it, so a second send returns once the first reload is done.
func started(
	t *testing.T,
	signingKey string,
	extra ...string,
) (*grpc.ClientConn, string, chan<- os.Signal) {
	t.Helper()
	// os.MkdirTemp, not t.TempDir: macOS limits a socket path to 104 bytes.
	dir, err := os.MkdirTemp("", "run") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{
  "listen": "`+sock+`",
  "envoy_socket": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "robots_agent": "ExampleBot",
  "skip_robots_txt": true,
  "signing_key": `+signingKey+strings.Join(extra, "")+`
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	reload := make(chan os.Signal)
	go func() { done <- run(ctx, path, reload) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	})

	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn, err := grpc.NewClient(
		"unix://"+sock,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	return conn, path, reload
}

// answer sends a request for example.com over conn and returns crawl-signer's
// answer to its headers.
func answer(t *testing.T, conn *grpc.ClientConn) *extprocv3.ProcessingResponse {
	t.Helper()
	stream, err := extprocv3.NewExternalProcessorClient(conn).Process(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	hs := []*corev3.HeaderValue{
		{Key: ":method", RawValue: []byte("GET")},
		{Key: ":scheme", RawValue: []byte("http")},
		{Key: ":authority", RawValue: []byte("example.com")},
		{Key: ":path", RawValue: []byte("/")},
	}
	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: hs}, EndOfStream: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}

	return resp
}

// signed sends a request for example.com over conn and returns the headers
// crawl-signer sets and the keyid in its metadata, after checking that the
// signature verifies with pub.
func signed(
	t *testing.T,
	conn *grpc.ClientConn,
	pub ed25519.PublicKey,
) (map[string]string, string) {
	t.Helper()
	resp := answer(t, conn)
	set := map[string]string{}
	for _, h := range resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
		set[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
	}
	if set["signature"] == "" {
		t.Fatalf("set %v (response %v)", set, resp)
	}
	md := resp.GetDynamicMetadata().GetFields()["crawl"].GetStructValue().GetFields()
	keyid := md["keyid"].GetStringValue()

	input := strings.TrimPrefix(set["signature-input"], "sig1=")
	created, expires := params(t, input)
	base, _ := sign.Base(
		sign.Request{Authority: "example.com"},
		sign.Agent{URL: "https://bot.example.com", Dictionary: true},
		sign.Cover{},
		keyid,
		"",
		created,
		expires,
	)
	sig, err := base64.StdEncoding.DecodeString(
		strings.Trim(strings.TrimPrefix(set["signature"], "sig1="), ":"),
	)
	if err != nil || !ed25519.Verify(pub, []byte(base), sig) {
		t.Errorf("signature %q doesn't verify with keyid %s (%v)", set["signature"], keyid, err)
	}

	return set, keyid
}

// With log_format json, a record is one JSON object with the time, the
// level, the message and its own keys, and run logs that way.
func TestJSONLog(t *testing.T) {
	var out bytes.Buffer
	jsonLogger(&out).Warn("signing fails", "key", "signing_key", "err", errors.New("down"))
	var rec map[string]any
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if rec["time"] == nil || rec["level"] != "WARN" || rec["msg"] != "signing fails" ||
		rec["key"] != "signing_key" || rec["err"] != "down" {
		t.Errorf("record %v", rec)
	}

	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
		`, "log_format": "json"`,
	)
	if _, ok := slog.Default().Handler().(*slog.JSONHandler); !ok {
		t.Errorf("run logs with %T", slog.Default().Handler())
	}
}

// The configured forms reach the signer: the default, and each host's own.
func TestSignatureAgent(t *testing.T) {
	a := signatureAgent(config.Config{
		SignatureAgent:     "https://bot.example.com",
		SignatureAgentForm: config.FormDictionary,
		SignatureAgentFormByHost: map[string]string{
			"example.com": config.FormString,
			"example.net": config.FormDictionary,
		},
	})
	for host, want := range map[string]string{
		"example.org":     `sig1="https://bot.example.com"`,
		"www.example.com": `"https://bot.example.com"`,
		"example.net":     `sig1="https://bot.example.com"`,
	} {
		if got := a.For(host).Header(); got != want {
			t.Errorf("%s: Signature-Agent %s, want %s", host, got, want)
		}
	}
}

// run wires the parts together: a request through its socket comes back
// with a signature that verifies against the key the keyid names, and the
// health service answers.
func TestRunServes(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	conn, path, _ := started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
	)

	if err := healthcheck(path, ""); err != nil {
		t.Errorf("healthcheck: %v", err)
	}

	// With the socket named, the probe reads no file: a configuration that
	// was changed and no longer parses doesn't fail it.
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := healthcheck(path, cfg.Listen); err != nil {
		t.Errorf("healthcheck by socket: %v", err)
	}
	if err := healthcheck(path, ""); err == nil {
		t.Error("healthcheck by a configuration that doesn't parse: want error")
	}

	set, keyid := signed(t, conn, testPublic(t))
	if set["user-agent"] != "ExampleBot/1.0" {
		t.Errorf("set %v", set)
	}
	if keyid != testKeyID {
		t.Errorf("keyid %q, want %q", keyid, testKeyID)
	}
}

// With reload_interval_seconds, a key file that changed is found and its key
// signs, without a signal; a file that is no key leaves the running key.
func TestReloadOnChange(t *testing.T) {
	reloadUnit = 10 * time.Millisecond
	t.Cleanup(func() { reloadUnit = time.Second })

	key := filepath.Join(t.TempDir(), "key")
	write := func(content string) {
		t.Helper()
		// Replaced, not rewritten, so no reload reads half a file.
		if err := os.WriteFile(key+".new", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(key+".new", key); err != nil {
			t.Fatal(err)
		}
	}
	write(testKey)
	conn, _, _ := started(
		t,
		`{"private_key": {"filename": "`+key+`"}}`,
		`, "reload_interval_seconds": 1`,
	)
	if _, keyid := signed(t, conn, testPublic(t)); keyid != testKeyID {
		t.Fatalf("keyid %q before the change", keyid)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	write(
		`{"kty":"OKP","crv":"Ed25519","d":"` + base64.RawURLEncoding.EncodeToString(
			priv.Seed(),
		) + `","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`,
	)
	want := thumbprint(t, pub)
	keyid := func() string {
		md := answer(t, conn).GetDynamicMetadata().GetFields()["crawl"].GetStructValue().GetFields()
		return md["keyid"].GetStringValue()
	}
	for range 200 {
		if keyid() == want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, got := signed(t, conn, pub); got != want {
		t.Fatalf("keyid %q after the file changed, want %q", got, want)
	}

	write("nope")
	time.Sleep(20 * reloadUnit)
	if _, got := signed(t, conn, pub); got != want {
		t.Errorf("keyid %q after the file became no key, want %q", got, want)
	}
}

// A file that changes while a reload reads the files is found at the next
// tick: the reload saw the file from before, or half of it.
func TestReloadFindsAChangeDuringIt(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(key, []byte(testKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{
  "listen": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "skip_robots_txt": true,
  "signing_key": {"private_key": {"filename": "`+key+`"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	r := &reloader{path: path, cfg: cfg, count: func(bool) {}}
	r.build = func(config.Config) (keyed, error) {
		if err := os.WriteFile(key, []byte("another key"), 0o600); err != nil {
			t.Fatal(err)
		}
		return keyed{}, errors.New("half a key")
	}
	r.reload(false)
	if fingerprint(path, r.cfg) == r.seen {
		t.Error("a file that changed during a reload counts as seen")
	}
}

// A reload that failed is tried again at the next tick, without a file
// changing: what failed it, such as a Transit that didn't answer, may have
// passed. Once it succeeds, a tick reloads only for a change again.
func TestTickRetriesAFailedReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{
  "listen": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "skip_robots_txt": true,
  "signing_key": {"private_key": {"inline_string": "a key"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	builds, counted := 0, []bool{}
	r := &reloader{
		path: path, cfg: cfg, srv: &swapServer{}, dir: &swapDirectory{},
		count: func(ok bool) { counted = append(counted, ok) },
		build: func(config.Config) (keyed, error) {
			if builds++; builds == 1 {
				return keyed{}, errors.New("transit: no answer")
			}
			return keyed{}, nil
		},
	}
	r.reload(false)

	ctx, cancel := context.WithCancel(context.Background())
	tick, done := make(chan time.Time), make(chan error)
	go func() { done <- serve(ctx, nil, nil, tick, r, nil) }()
	// Three ticks: the second is taken once the first is done with.
	for range 3 {
		tick <- time.Time{}
	}
	cancel()
	<-done

	if builds != 2 || !slices.Equal(counted, []bool{false, true}) {
		t.Errorf("%d reloads, counted %v; want the failed one and one retry", builds, counted)
	}
}

// Guards: I3
// A reload signs with the key the configuration names now, under its keyid.
// A key that can't be opened, or a keyid that isn't its thumbprint, leaves
// the running key in place.
func TestReload(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	conn, path, reload := started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
	)
	if _, keyid := signed(t, conn, testPublic(t)); keyid != testKeyID {
		t.Fatalf("keyid %q before the reload", keyid)
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	jwk := `{"kty":"OKP","crv":"Ed25519","d":"` + base64.RawURLEncoding.EncodeToString(
		priv.Seed(),
	) + `","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`
	want := thumbprint(t, pub)

	t.Setenv("CRAWL_SIGNER_TEST_KEY", jwk)
	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP
	if _, keyid := signed(t, conn, pub); keyid != want {
		t.Fatalf("keyid %q after the reload, want %q", keyid, want)
	}

	// Neither a key that is no key, nor a configuration that doesn't parse,
	// nor a keyid that names another key replaces the running one. Each
	// state fails on its own, so a reload that overlaps the next doesn't
	// matter; the last send returns once the one before it is done.
	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CRAWL_SIGNER_TEST_KEY", "nope")
	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP
	mismatched := strings.Replace(
		string(config),
		`"signing_key": {`,
		`"signing_key": {"keyid": "`+want+`", `,
		1,
	)
	if err := os.WriteFile(path, []byte(mismatched), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP
	reload <- syscall.SIGHUP
	if _, keyid := signed(t, conn, pub); keyid != want {
		t.Errorf("keyid %q after reloads that failed, want %q", keyid, want)
	}
}

// A reload applies the Signature-Agent forms the configuration has now, and
// keeps the running ones when the file is no good.
func TestReloadAppliesTheForms(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	conn, path, reload := started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
	)
	agent := func() string {
		t.Helper()
		for _, h := range answer(t, conn).GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if h.GetHeader().GetKey() == "signature-agent" {
				return string(h.GetHeader().GetRawValue())
			}
		}
		t.Fatal("no Signature-Agent")
		return ""
	}
	if got := agent(); got != `sig1="https://bot.example.com"` {
		t.Fatalf("Signature-Agent %s before the reload", got)
	}

	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write := func(old, replacement string) {
		t.Helper()
		next := strings.Replace(string(config), old, replacement, 1)
		if next == string(config) {
			t.Fatalf("no %s in the configuration", old)
		}
		if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
			t.Fatal(err)
		}
		reload <- syscall.SIGHUP
		reload <- syscall.SIGHUP
	}

	write(
		`"robots_agent"`,
		`"signature_agent_form_by_host": {"example.com": "string"}, "robots_agent"`,
	)
	if got := agent(); got != `"https://bot.example.com"` {
		t.Errorf("Signature-Agent %s after a reload gave the host the string form", got)
	}

	write(`"robots_agent"`, `"signature_agent_form": "list", "robots_agent"`)
	if got := agent(); got != `"https://bot.example.com"` {
		t.Errorf("Signature-Agent %s after a reload that failed", got)
	}

	write(`"robots_agent"`, `"signature_agent_form": "dictionary", "robots_agent"`)
	if got := agent(); got != `sig1="https://bot.example.com"` {
		t.Errorf("Signature-Agent %s after a reload took the host's form away", got)
	}
}

// params reads created and expires from a Signature-Input value.
func params(t *testing.T, input string) (int64, int64) {
	t.Helper()
	var created, expires int64
	for p := range strings.SplitSeq(input, ";") {
		k, v, _ := strings.Cut(p, "=")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "created":
			created = n
		case "expires":
			expires = n
		}
	}
	if created == 0 || expires == 0 {
		t.Fatalf("Signature-Input %q", input)
	}
	return created, expires
}

func testPublic(t *testing.T) ed25519.PublicKey {
	t.Helper()
	k, err := sign.NewLocalKey([]byte(testKey))
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

// -check-envoy reads the dump from a file or from Envoy's admin socket, and
// fails when the configuration doesn't meet E1.
func TestCheckEnvoy(t *testing.T) {
	// os.MkdirTemp, not t.TempDir: macOS limits a socket path to 104 bytes.
	dir, err := os.MkdirTemp("", "check") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{
  "listen": "/nonexistent",
  "envoy_socket": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "robots_agent": "ExampleBot",
  "robots_cache_bytes": 1048576,
  "signing_key": {"private_key": {"inline_string": "unread"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	file := filepath.Join("..", "..", "internal", "envoycheck", "testdata", "config_dump.json")
	dump, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := checkEnvoy(path, file, &out); err != nil {
		t.Errorf("the example's dump from a file: %v\n%s", err, out.String())
	}

	sock := filepath.Join(dir, "admin.sock")
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(
		string(dump),
		`"processing_mode": {`,
		`"failure_mode_allow": true, "processing_mode": {`,
		1,
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/config_dump", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(broken))
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go srv.Serve(lis)
	t.Cleanup(func() { srv.Close() })

	out.Reset()
	if err := checkEnvoy(path, sock, &out); err == nil ||
		!strings.Contains(out.String(), "failure_mode_allow: true") {
		t.Errorf("a dump with failure_mode_allow from a socket: %v\n%s", err, out.String())
	}
	if err := checkEnvoy(path, filepath.Join(dir, "missing"), &out); err == nil {
		t.Error("no error for a source that doesn't exist")
	}
}

// thumbprint is pub's keyid.
func thumbprint(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	keyid, err := sign.Thumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	return keyid
}

// config can't import sign, so each lists the components; they must agree.
func TestConfigComponentsAreTheSignersOrder(t *testing.T) {
	if !slices.Equal(
		slices.Sorted(slices.Values(config.Components)),
		slices.Sorted(slices.Values(sign.Order)),
	) {
		t.Errorf("config allows %v, the signer covers %v", config.Components, sign.Order)
	}
}

// Guards: I3
// A reload that turns components on or off serves no signature minted
// under the settings before it.
func TestReloadAppliesSignatureComponents(t *testing.T) {
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	conn, path, reload := started(
		t,
		`{"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}`,
	)
	input := func() string {
		t.Helper()
		for _, h := range answer(t, conn).GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if h.GetHeader().GetKey() == "signature-input" {
				return string(h.GetHeader().GetRawValue())
			}
		}
		t.Fatal("no Signature-Input")
		return ""
	}
	narrow := func(in string) bool {
		return strings.HasPrefix(in, `sig1=("@authority" "signature-agent";key="sig1");`) &&
			!strings.Contains(in, "nonce=")
	}
	if in := input(); !narrow(in) {
		t.Fatalf("Signature-Input %s before the reload", in)
	}

	config, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		reload <- syscall.SIGHUP
		reload <- syscall.SIGHUP
	}

	write(strings.Replace(string(config), `"robots_agent"`,
		`"signature_components": ["@path"], "signature_nonce": true, "robots_agent"`, 1))
	if in := input(); !strings.HasPrefix(
		in,
		`sig1=("@authority" "@path" "signature-agent";key="sig1");`,
	) ||
		!strings.Contains(in, ";nonce=") {
		t.Errorf("Signature-Input %s after a reload added @path and a nonce", in)
	}

	write(string(config))
	if in := input(); !narrow(in) {
		t.Errorf("Signature-Input %s after a reload took them away", in)
	}
}
