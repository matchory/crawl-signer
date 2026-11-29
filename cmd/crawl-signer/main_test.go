package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	keyid := sign.Thumbprint(pub)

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
	if err != nil || len(keys) != 2 || sign.Thumbprint(keys[1].Public) != testKeyID {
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

// run wires the parts together: a request through its socket comes back
// with a signature that verifies against the key the keyid names, and the
// health service answers.
func TestRunServes(t *testing.T) {
	// os.MkdirTemp, not t.TempDir: macOS limits a socket path to 104 bytes.
	dir, err := os.MkdirTemp("", "run") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	path := filepath.Join(dir, "config.json")
	t.Setenv("CRAWL_SIGNER_TEST_KEY", testKey)
	if err := os.WriteFile(path, []byte(`{
  "listen": "`+sock+`",
  "envoy_socket": "/nonexistent",
  "user_agent": "ExampleBot/1.0",
  "signature_agent": "https://bot.example.com",
  "robots_agent": "ExampleBot",
  "skip_robots_txt": true,
  "signing_key": {"private_key": {"environment_variable": "CRAWL_SIGNER_TEST_KEY"}}
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, path) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	})

	var conn *grpc.ClientConn
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn, err = grpc.NewClient(
		"unix://"+sock,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := healthcheck(path); err != nil {
		t.Errorf("healthcheck: %v", err)
	}

	stream, err := extprocv3.NewExternalProcessorClient(conn).Process(ctx)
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
	set := map[string]string{}
	for _, h := range resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
		set[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
	}
	if set["user-agent"] != "ExampleBot/1.0" || set["signature"] == "" {
		t.Fatalf("set %v (response %v)", set, resp)
	}
	md := resp.GetDynamicMetadata().GetFields()["crawl"].GetStructValue().GetFields()
	if got := md["keyid"].GetStringValue(); got != testKeyID {
		t.Errorf("keyid %q, want %q", got, testKeyID)
	}

	input := strings.TrimPrefix(set["signature-input"], "sig1=")
	created, expires := params(t, input)
	base, _ := sign.Base(
		"example.com",
		sign.Agent{URL: "https://bot.example.com"},
		testKeyID,
		created,
		expires,
	)
	sig, err := base64.StdEncoding.DecodeString(
		strings.Trim(strings.TrimPrefix(set["signature"], "sig1="), ":"),
	)
	if err != nil || !ed25519.Verify(testPublic(t), []byte(base), sig) {
		t.Errorf("signature %q doesn't verify (%v)", set["signature"], err)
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
