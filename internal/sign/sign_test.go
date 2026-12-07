package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/matchory/crawl-signer/internal/rules"
)

// The base for the structured-string form Cloudflare verifies: no key
// parameter anywhere.
const wantStringBase = `"@authority": example.com
"signature-agent": "https://bot.example.com"
"@signature-params": ("@authority" "signature-agent");created=1795425000;expires=1795425060;keyid="K";alg="ed25519";tag="web-bot-auth"`

func TestBaseString(t *testing.T) {
	base, input := Base(req("example.com"), Agent{URL: "https://bot.example.com"},
		nil, "K", "",
		1795425000,
		1795425060,
	)
	if base != wantStringBase {
		t.Errorf("base:\n%s\nwant:\n%s", base, wantStringBase)
	}
	if strings.Contains(input, "key=") {
		t.Errorf("input has a key parameter: %q", input)
	}
	if h := (Agent{URL: "https://bot.example.com"}).Header(); h != `"https://bot.example.com"` {
		t.Errorf("header %q", h)
	}
}

const wantDictionaryBase = `"@authority": example.com
"signature-agent";key="sig1": "https://bot.example.com"
"@signature-params": ("@authority" "signature-agent";key="sig1");created=1795425000;expires=1795425060;keyid="K";alg="ed25519";tag="web-bot-auth"`

func TestBaseDictionary(t *testing.T) {
	a := Agent{URL: "https://bot.example.com", Dictionary: true}
	base, input := Base(req("example.com"), a, nil, "K", "", 1795425000, 1795425060)
	if base != wantDictionaryBase {
		t.Errorf("base:\n%s\nwant:\n%s", base, wantDictionaryBase)
	}
	_, params, _ := strings.Cut(wantDictionaryBase, `"@signature-params": `)
	if input != "sig1="+params {
		t.Errorf("input: got %q", input)
	}
	if h := a.Header(); h != `sig1="https://bot.example.com"` {
		t.Errorf("header %q", h)
	}
}

func TestAgentFor(t *testing.T) {
	a := Agent{
		URL: "https://bot.example.com",
		ByHost: map[string]bool{
			"example.com":     true,
			"api.example.com": false,
			"example.net":     true,
			"2.1":             true,
			"192.0.2.7":       true,
		},
	}
	for authority, want := range map[string]bool{
		"192.0.2.1":             false,
		"192.0.2.7":             true,
		"192.0.2.7:8080":        true,
		"example.com":           true,
		"example.com.":          true,
		"example.com:8443":      true,
		"www.example.com":       true,
		"a.b.example.com":       true,
		"api.example.com":       false,
		"v1.api.example.com":    false,
		"notexample.com":        false,
		"example.com.evil.test": false,
		"example.org":           false,
		"[2001:db8::1]:8443":    false,
	} {
		got := a.For(authority)
		if got.Dictionary != want || got.URL != a.URL {
			t.Errorf("%s: dictionary %v, want %v", authority, got.Dictionary, want)
		}
	}

	d := Agent{Dictionary: true, ByHost: map[string]bool{"example.com": false}}
	if !d.For("example.org").Dictionary || d.For("www.example.com").Dictionary {
		t.Error("a dictionary default with a string override")
	}
}

// Guards: I3
func TestSignatureVerifiesInTheFormOfItsHost(t *testing.T) {
	fb, pub := newFake(t)
	now := time.Unix(1795425007, 0)
	a := Agent{URL: "https://bot.example.com", ByHost: map[string]bool{"example.net": true}}
	s := NewSigner(fb, a, Cover{}, "K", func() time.Time { return now })

	for authority, want := range map[string]string{
		"example.com":     wantStringBase,
		"www.example.net": strings.Replace(wantDictionaryBase, "example.com", "www.example.net", 1),
	} {
		hs, err := s.Headers(context.Background(), req(authority))
		if err != nil {
			t.Fatal(err)
		}
		m := hmap(hs)
		_, params, _ := strings.Cut(want, `"@signature-params": `)
		if m["Signature-Input"] != "sig1="+params {
			t.Errorf("%s: Signature-Input %q", authority, m["Signature-Input"])
		}
		if wantAgent := a.For(authority).Header(); m["Signature-Agent"] != wantAgent {
			t.Errorf("%s: Signature-Agent %q, want %q", authority, m["Signature-Agent"], wantAgent)
		}
		if !verifies(pub, want, m["Signature"]) {
			t.Errorf("%s: the signature doesn't verify over its base", authority)
		}
	}
}

type fakeBackend struct {
	priv    ed25519.PrivateKey
	calls   atomic.Int32
	gate    chan struct{}
	entered chan struct{}
	err     error
}

func (f *fakeBackend) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	f.calls.Add(1)
	if f.gate != nil {
		f.entered <- struct{}{}
		<-f.gate
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return ed25519.Sign(f.priv, msg), nil
}

func newFake(t *testing.T) (*fakeBackend, ed25519.PublicKey) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeBackend{priv: priv}, pub
}

var agent = Agent{URL: "https://bot.example.com"}

// verifies reports whether the Signature header value sig1=:…: is pub's
// signature over base.
func verifies(pub ed25519.PublicKey, base, header string) bool {
	sig, err := base64.StdEncoding.DecodeString(
		strings.TrimSuffix(strings.TrimPrefix(header, "sig1=:"), ":"),
	)
	return err == nil && ed25519.Verify(pub, []byte(base), sig)
}

func hmap(hs []rules.Header) map[string]string {
	m := map[string]string{}
	for _, h := range hs {
		m[h.Name] = h.Value
	}
	return m
}

// Guards: I3
func TestSignatureVerifies(t *testing.T) {
	fb, pub := newFake(t)
	now := time.Unix(1795425007, 0)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return now })
	hs, err := s.Headers(context.Background(), req("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	m := hmap(hs)
	if m["Signature-Agent"] != `"https://bot.example.com"` {
		t.Errorf("Signature-Agent: %q", m["Signature-Agent"])
	}
	base, input := Base(req("example.com"), agent, nil, "K", "", 1795425000, 1795425060)
	if m["Signature-Input"] != input {
		t.Errorf("Signature-Input: %q, want %q", m["Signature-Input"], input)
	}
	if !verifies(pub, base, m["Signature"]) {
		t.Errorf("signature does not verify: %q", m["Signature"])
	}
}

// Guards: I3
func TestWindowCache(t *testing.T) {
	fb, _ := newFake(t)
	now := time.Unix(1795425007, 0)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return now })
	ctx := context.Background()
	h1, _ := s.Headers(ctx, req("example.com"))
	h2, _ := s.Headers(ctx, req("example.com"))
	if fb.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", fb.calls.Load())
	}
	if !strings.Contains(hmap(h1)["Signature-Input"], "created=1795425000;") ||
		hmap(h1)["Signature"] != hmap(h2)["Signature"] {
		t.Errorf("unexpected headers %v", h1)
	}
	s.Headers(ctx, req("other.example"))
	if fb.calls.Load() != 2 {
		t.Errorf("other authority: calls = %d, want 2", fb.calls.Load())
	}
	now = time.Unix(1795425050, 0)
	h3, _ := s.Headers(ctx, req("example.com"))
	if fb.calls.Load() != 3 {
		t.Errorf("past expires-10: calls = %d, want 3", fb.calls.Load())
	}
	if in := hmap(h3)["Signature-Input"]; !strings.Contains(
		in,
		"created=1795425030;expires=1795425090;",
	) {
		t.Errorf("re-sign window: %q", in)
	}
}

// Guards: I3
// From 20 s before expiry the signature is renewed in the background while
// the cached one, still valid for over 10 s, is served.
func TestBackgroundRefresh(t *testing.T) {
	fb, _ := newFake(t)
	now := time.Unix(1795425007, 0)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return now })
	ctx := context.Background()
	s.Headers(ctx, req("example.com"))

	now = time.Unix(1795425041, 0)
	h, _ := s.Headers(ctx, req("example.com"))
	if in := hmap(h)["Signature-Input"]; !strings.Contains(in, "created=1795425000;") {
		t.Errorf("served %q, want the cached signature", in)
	}
	s.w.group.Do("example.com", func() (any, error) { return struct{}{}, nil })
	if fb.calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", fb.calls.Load())
	}
	h, _ = s.Headers(ctx, req("example.com"))
	if in := hmap(h)["Signature-Input"]; !strings.Contains(in, "created=1795425030;") {
		t.Errorf("after the refresh: %q", in)
	}
}

// Guards: I1
func TestTransitDown(t *testing.T) {
	fb, _ := newFake(t)
	now := time.Unix(1795425007, 0)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return now })
	ctx := context.Background()
	if _, err := s.Headers(ctx, req("example.com")); err != nil {
		t.Fatal(err)
	}
	fb.err = errors.New("down")
	if _, err := s.Headers(ctx, req("example.com")); err != nil {
		t.Errorf("cached entry should be served: %v", err)
	}
	if _, err := s.Headers(ctx, req("fresh.example")); err == nil {
		t.Error("want error with no cache entry")
	}
	// The failure is remembered: no call to the backend for 5 seconds.
	calls := fb.calls.Load()
	if _, err := s.Headers(ctx, req("fresh.example")); err == nil || fb.calls.Load() != calls {
		t.Errorf("right after a failure: %v, %d calls", err, fb.calls.Load()-calls)
	}
	// Refresh window failing: the still-valid entry is served.
	now = time.Unix(1795425055, 0)
	if _, err := s.Headers(ctx, req("example.com")); err != nil {
		t.Errorf("still-valid entry should be served on refresh failure: %v", err)
	}
	now = time.Unix(1795425061, 0)
	if _, err := s.Headers(ctx, req("example.com")); err == nil {
		t.Error("expired entry must not be served")
	}
}

func unixServer(t *testing.T, h http.Handler) string {
	// t.TempDir's path, which holds the test's name, can exceed the 104
	// bytes macOS allows a socket path.
	dir, err := os.MkdirTemp("", "sign") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "bao.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return sock
}

func TestTransitWire(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body struct {
			Input      string `json:"input"`
			KeyVersion int    `json:"key_version"`
		}
		json.Unmarshal(b, &body)
		if r.Method != "PUT" || r.URL.Path != "/v1/transit/sign/web-bot-auth" ||
			r.Header.Get("Content-Type") != "application/json" ||
			body.Input != base64.StdEncoding.EncodeToString([]byte("msg")) || body.KeyVersion != 3 {
			t.Errorf("bad request %s %s %s", r.Method, r.URL.Path, b)
		}
		w.Write(
			[]byte(
				`{"data":{"signature":"vault:v3:` + base64.StdEncoding.EncodeToString(
					[]byte("sigbytes"),
				) + `"}}`,
			),
		)
	}))
	got, err := mustTransit(
		t,
		"unix://"+sock,
		"web-bot-auth",
		3,
	).Sign(context.Background(), []byte("msg"))
	if err != nil || string(got) != "sigbytes" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestTransitStatusError(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "secret-detail", http.StatusServiceUnavailable)
	}))
	_, err := mustTransit(t, "unix://"+sock, "k", 1).Sign(context.Background(), []byte("m"))
	if err == nil || !strings.Contains(err.Error(), "503") ||
		strings.Contains(err.Error(), "secret-detail") {
		t.Errorf("err = %v", err)
	}

	// Nor does a 200 put its text into the error.
	sock = unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"errors":["secret-detail"],"request_id":"x"}`))
	}))
	_, err = mustTransit(t, "unix://"+sock, "k", 1).Sign(context.Background(), []byte("m"))
	if err == nil || strings.Contains(err.Error(), "secret-detail") {
		t.Errorf("err = %v", err)
	}
}

// Every way to write a socket's URL that the configuration accepts reaches
// the socket.
func TestTransitSocketAddresses(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"data":{"signature":"vault:v1:AA=="}}`))
	}))
	// A path is percent-decoded, as a URL's is.
	link := filepath.Join(filepath.Dir(sock), "a%b")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	encoded := "unix://" + strings.ReplaceAll(link, "%", "%25")
	for _, address := range []string{"unix://" + sock, "unix:" + sock, "unix://localhost" + sock, encoded} {
		if _, err := mustTransit(
			t,
			address,
			"k",
			1,
		).Sign(context.Background(), []byte("m")); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestTransitBodyCap(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"data":{"signature":"vault:v1:` + strings.Repeat("A", 70<<10) + `"}}`))
	}))
	if _, err := mustTransit(
		t,
		"unix://"+sock,
		"k",
		1,
	).Sign(context.Background(), []byte("m")); err == nil {
		t.Error("oversized response: want error")
	}
}

func TestTransitTimeout(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	start := time.Now()
	_, err := mustTransit(t, "unix://"+sock, "k", 1).Sign(context.Background(), []byte("m"))
	if err == nil || time.Since(start) > 4*time.Second {
		t.Errorf("err = %v after %v, want timeout near 2s", err, time.Since(start))
	}
}

func TestConcurrentMissesShareOneCall(t *testing.T) {
	fb, _ := newFake(t)
	fb.gate = make(chan struct{})
	fb.entered = make(chan struct{}, 8)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return time.Unix(1795425007, 0) })
	ctx1, cancel1 := context.WithCancel(context.Background())
	errs := make(chan error, 8)
	call := func(ctx context.Context) {
		_, err := s.Headers(ctx, req("example.com"))
		errs <- err
	}
	go call(ctx1)
	select {
	case <-fb.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("backend never called")
	}
	for range 7 {
		go call(context.Background())
	}
	cancel1()
	close(fb.gate)
	for i := range 8 {
		select {
		case err := <-errs:
			if err != nil {
				t.Errorf("caller %d: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("callers did not return")
		}
	}
	if n := fb.calls.Load(); n != 1 {
		t.Errorf("calls = %d, want 1", n)
	}
}

func TestInvalidAuthorityNotSigned(t *testing.T) {
	fb, _ := newFake(t)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return time.Unix(1795425007, 0) })
	for _, a := range []string{"", ".", ":443"} {
		if _, err := s.Headers(context.Background(), req(a)); err == nil {
			t.Errorf("%q: want error", a)
		}
	}
	if fb.calls.Load() != 0 {
		t.Errorf("backend called %d times", fb.calls.Load())
	}
}

// The client joins the mount and the key into the path unescaped and
// resolves dot segments, so a name with a slash or of dots, which Transit
// doesn't allow anyway, is refused before it names another path.
func TestTransitRefusesAKeyThatNamesAnotherPath(t *testing.T) {
	for _, k := range [][2]string{
		{"transit", "a/../b"},
		{"transit", ".."},
		{"transit", "."},
		{"transit", ""},
		{"..", "k"},
		{"a/../b", "k"},
	} {
		if _, err := NewTransit("http://127.0.0.1:1", k[0], k[1], 1, ""); err == nil {
			t.Errorf("mount %q, key %q: want error", k[0], k[1])
		}
	}
}

func TestHeadersAreCopies(t *testing.T) {
	fb, _ := newFake(t)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return time.Unix(1795425007, 0) })
	h1, _ := s.Headers(context.Background(), req("example.com"))
	h1[0].Value = "x"
	h2, _ := s.Headers(context.Background(), req("example.com"))
	if h2[0].Value == "x" {
		t.Error("cached slice was mutated through the returned one")
	}
}

func mustTransit(t *testing.T, address, key string, version int) *Transit {
	t.Helper()
	tr, err := NewTransit(address, "transit", key, version, "")
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestTransitHTTPMountAndToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret-transit/sign/k" || r.Header.Get("X-Vault-Token") != "s.token" {
			t.Errorf("path %q, token %q", r.URL.Path, r.Header.Get("X-Vault-Token"))
		}
		w.Write([]byte(`{"data":{"signature":"vault:v1:AA=="}}`))
	}))
	t.Cleanup(srv.Close)
	tr, err := NewTransit(srv.URL+"/", "/secret-transit/", "k", 1, "s.token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sign(context.Background(), []byte("m")); err != nil {
		t.Error(err)
	}
}

func TestTransitSendsNoTokenWhenEmpty(t *testing.T) {
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["X-Vault-Token"]; ok {
			t.Error("X-Vault-Token sent without a token")
		}
		for _, name := range []string{"X-Vault-Namespace", "X-Vault-Wrap-Ttl", "X-From-The-Environment"} {
			if _, ok := r.Header[name]; ok {
				t.Errorf("%s sent", name)
			}
		}
		w.Write([]byte(`{"data":{"signature":"vault:v1:AA=="}}`))
	}))
	// The configuration decides, not the Vault client's environment.
	t.Setenv("VAULT_TOKEN", "from-the-environment")
	t.Setenv("VAULT_NAMESPACE", "from-the-environment")
	t.Setenv("VAULT_WRAP_TTL", "5m")
	t.Setenv("VAULT_HEADERS", `{"X-From-The-Environment": "1"}`)
	if _, err := mustTransit(
		t,
		"unix://"+sock,
		"k",
		1,
	).Sign(context.Background(), []byte("m")); err != nil {
		t.Error(err)
	}
}

// keyJSON is Transit's answer to a key read: one key version of type typ.
func keyJSON(typ string, version int, pub []byte) string {
	return fmt.Sprintf(`{"data":{"type":%q,"keys":{"%d":{"public_key":%q}}}}`,
		typ, version, base64.StdEncoding.EncodeToString(pub))
}

func TestTransitPublicKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/keys-mount/keys/web-bot-auth" ||
			r.Header.Get("X-Vault-Token") != "tok" {
			t.Errorf("bad request %s %s", r.Method, r.URL.Path)
		}
		w.Write([]byte(keyJSON("ed25519", 2, pub)))
	}))
	defer srv.Close()

	tr, err := NewTransit(srv.URL, "keys-mount", "web-bot-auth", 2, "tok")
	if err != nil {
		t.Fatal(err)
	}
	got, err := tr.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(pub) {
		t.Fatalf("PublicKey = %x, want %x", got, pub)
	}

	for name, body := range map[string]string{
		"missing version": keyJSON("ed25519", 1, pub),
		"wrong type":      keyJSON("rsa-2048", 2, pub),
		"short key":       keyJSON("ed25519", 2, pub[:3]),
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(body))
		}))
		tr, _ := NewTransit(s.URL, "transit", "web-bot-auth", 2, "")
		if _, err := tr.PublicKey(context.Background()); err == nil {
			t.Errorf("%s: want error", name)
		}
		s.Close()
	}
}

// The token goes only to the configured address: a redirect isn't followed,
// also one that carries an answer, and no proxy or address from the
// environment is used.
func TestTransitStaysOnItsAddress(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect followed, token %q", r.Header.Get("X-Vault-Token"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
		pub, _, _ := ed25519.GenerateKey(nil)
		if r.Method == http.MethodGet {
			w.Write([]byte(keyJSON("ed25519", 1, pub)))
		} else {
			w.Write([]byte(`{"data":{"signature":"vault:v1:AA=="}}`))
		}
	}))
	defer srv.Close()
	for _, name := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "VAULT_ADDR", "VAULT_AGENT_ADDR", "VAULT_PROXY_ADDR", "VAULT_HTTP_PROXY",
	} {
		t.Setenv(name, other.URL)
	}

	tr, err := NewTransit(srv.URL, "transit", "k", 1, "s.token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sign(context.Background(), []byte("m")); err == nil ||
		!strings.Contains(err.Error(), "307") {
		t.Errorf("Sign through a redirect: %v, want status 307", err)
	}
	if _, err := tr.PublicKey(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "307") {
		t.Errorf("PublicKey through a redirect: %v, want status 307", err)
	}
}

// Guards: I3
// A backend that signs with another key than the one the keyid names fails.
func TestVerifiedRefusesAnotherKey(t *testing.T) {
	fb, pub := newFake(t)
	if _, err := Verified(fb, pub).Sign(context.Background(), []byte("m")); err != nil {
		t.Fatalf("own key: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := Verified(fb, other).Sign(context.Background(), []byte("m")); err == nil {
		t.Error("a signature by another key passed")
	}
}

// A token renewed where it is read from is picked up after a 403, without a
// restart.
func TestTransitRereadsToken(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	var seen []string
	sock := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("X-Vault-Token"))
		if r.Header.Get("X-Vault-Token") != "new" {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		var body struct {
			Input string `json:"input"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		msg, _ := base64.StdEncoding.DecodeString(body.Input)
		fmt.Fprintf(w, `{"data":{"signature":"vault:v1:%s"}}`,
			base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)))
	}))
	tr, err := NewTransit("unix://"+sock, "transit", "k", 1, "old")
	if err != nil {
		t.Fatal(err)
	}
	tr.TokenSource = func() (string, error) { return "new\n", nil }
	sig, err := tr.Sign(context.Background(), []byte("m"))
	if err != nil || !ed25519.Verify(priv.Public().(ed25519.PublicKey), []byte("m"), sig) {
		t.Fatalf("Sign = %v", err)
	}
	if len(seen) != 2 || seen[0] != "old" || seen[1] != "new" {
		t.Errorf("tokens sent: %q", seen)
	}

	// An unchanged token isn't retried.
	tr.c.SetToken("stale")
	seen = nil
	tr.TokenSource = func() (string, error) { return "stale\n", nil }
	if _, err := tr.Sign(context.Background(), []byte("m")); err == nil || len(seen) != 1 {
		t.Errorf("unchanged token: %v, %d requests", err, len(seen))
	}
}

// A slow Transit gets at most maxConns calls at once: the rest wait for a
// connection instead of opening more.
func TestTransitBoundsConnections(t *testing.T) {
	var now, most atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := now.Add(1)
		defer now.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		w.Write([]byte(`{"data":{"signature":"vault:v1:AAAA"}}`))
	}))
	defer srv.Close()

	tr, err := NewTransit(srv.URL, "transit", "k", 1, "")
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 4 * maxConns {
		wg.Go(func() {
			if _, err := tr.Sign(context.Background(), []byte("x")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	if m := most.Load(); m > maxConns {
		t.Errorf("%d calls at once, want at most %d", m, maxConns)
	}
}

// An answer that says to slow down doesn't cost the connection: the next
// call goes over the one that is open, not over a new one to a server that
// just asked for less.
func TestTransitKeepsItsConnectionAfterA429(t *testing.T) {
	var calls, conns atomic.Int32
	srv := httptest.NewUnstartedServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 2 {
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			w.Write([]byte(`{"data":{"signature":"vault:v1:AA=="}}`))
		}),
	)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	tr, err := NewTransit(srv.URL, "transit", "k", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := tr.Sign(context.Background(), []byte("m")); (err != nil) != (i == 1) {
			t.Errorf("call %d: %v", i+1, err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections for three calls, want 1", n)
	}
}

// VAULT_SKIP_VERIFY doesn't turn off the check of Transit's certificate: a
// server whose certificate nothing vouches for gets no request.
func TestTransitVerifiesTheCertificateWhateverTheEnvironment(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent, token %q", r.Header.Get("X-Vault-Token"))
	}))
	defer srv.Close()
	// The server logs the handshake the client breaks off.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Setenv("VAULT_SKIP_VERIFY", "true")

	tr, err := NewTransit(srv.URL, "transit", "k", 1, "s.token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sign(context.Background(), []byte("m")); err == nil ||
		!strings.Contains(err.Error(), "certificate") {
		t.Errorf("Sign = %v, want a certificate error", err)
	}
}
