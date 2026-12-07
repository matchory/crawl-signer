package sign

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

// req is a GET for / at authority a, received as written.
func req(a string) Request {
	return Request{Method: "GET", Scheme: "https", Authority: a, Received: a, Path: "/"}
}

const wantAllComponents = `"@authority": example.com
"@method": GET
"@path": /page
"@query": ?x=1
"@target-uri": https://example.com/page?x=1
"signature-agent";key="sig1": "https://bot.example.com"
"@signature-params": ("@authority" "@method" "@path" "@query" "@target-uri" "signature-agent";key="sig1");created=1795425000;expires=1795425060;nonce="N";keyid="K";alg="ed25519";tag="web-bot-auth"`

// Guards: I3
func TestBaseAllComponents(t *testing.T) {
	base, input := Base(
		Request{
			Method:    "GET",
			Scheme:    "https",
			Authority: "example.com",
			Received:  "example.com",
			Path:      "/page?x=1",
		},
		Agent{URL: "https://bot.example.com", Dictionary: true},
		[]string{"@target-uri", "@method", "@query", "@path"},
		"K",
		"N",
		1795425000,
		1795425060,
	)
	if base != wantAllComponents {
		t.Errorf("base:\n%s\nwant:\n%s", base, wantAllComponents)
	}
	_, params, _ := strings.Cut(wantAllComponents, `"@signature-params": `)
	if input != "sig1="+params {
		t.Errorf("input %q", input)
	}
}

// line returns the line of base for component id.
func line(base, id string) string {
	for l := range strings.SplitSeq(base, "\n") {
		if v, ok := strings.CutPrefix(l, `"`+id+`": `); ok {
			return v
		}
	}
	return "<none>"
}

func TestComponentValues(t *testing.T) {
	for _, c := range []struct {
		method, scheme, path string
		id, value            string
	}{
		{"GET", "https", "/page", "@path", "/page"},
		{"GET", "https", "/page", "@query", "?"},
		{"GET", "https", "/page?", "@query", "?"},
		{"GET", "https", "/p?a=1?b", "@query", "?a=1?b"},
		{"GET", "https", "", "@path", "/"},
		{"HEAD", "https", "/", "@method", "HEAD"},
		{"GET", "http", "/x?y", "@target-uri", "http://a.example/x?y"},
	} {
		r := req("a.example")
		r.Method, r.Scheme, r.Path = c.method, c.scheme, c.path
		base, _ := Base(r, agent, Order, "K", "", 1, 2)
		if got := line(base, c.id); got != c.value {
			t.Errorf("%+v: %s is %q, want %q", r, c.id, got, c.value)
		}
	}
}

// Guards: I3
// A verifier rebuilds @target-uri from the Host it receives, which Envoy
// forwards as the caller wrote it; @authority is normalised.
func TestTargetURIUsesTheReceivedAuthority(t *testing.T) {
	r := Request{
		Method:    "GET",
		Scheme:    "https",
		Authority: "example.com",
		Received:  "Example.com:443",
		Path:      "/page",
	}
	base, _ := Base(r, agent, []string{"@target-uri"}, "K", "", 1, 2)
	if got := line(base, "@authority"); got != "example.com" {
		t.Errorf("@authority %q", got)
	}
	if got := line(base, "@target-uri"); got != "https://Example.com:443/page" {
		t.Errorf("@target-uri %q", got)
	}
}

// Guards: I3
func TestNarrowSignerCaches(t *testing.T) {
	fb, _ := newFake(t)
	s := NewSigner(fb, agent, Cover{}, "K", func() time.Time { return time.Unix(1795425007, 0) })
	a, b := req("example.com"), req("example.com")
	b.Path = "/other"
	h1, _ := s.Headers(context.Background(), a)
	h2, _ := s.Headers(context.Background(), b)
	if fb.calls.Load() != 1 || hmap(h1)["Signature"] != hmap(h2)["Signature"] {
		t.Errorf(
			"calls %d; signatures %q and %q",
			fb.calls.Load(),
			hmap(h1)["Signature"],
			hmap(h2)["Signature"],
		)
	}
}

// Guards: I3
func TestOptedInSignerSignsEachRequest(t *testing.T) {
	fb, pub := newFake(t)
	cover := Cover{Components: []string{"@path"}}
	s := NewSigner(fb, agent, cover, "K", func() time.Time { return time.Unix(1795425007, 0) })
	for i, path := range []string{"/a", "/b"} {
		r := req("example.com")
		r.Path = path
		hs, err := s.Headers(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		if int(fb.calls.Load()) != i+1 {
			t.Fatalf("%s: calls %d, want %d", path, fb.calls.Load(), i+1)
		}
		m := hmap(hs)
		base, input := Base(r, agent, cover.Components, "K", "", 1795425007, 1795425067)
		if m["Signature-Input"] != input {
			t.Errorf("%s: Signature-Input %q, want %q", path, m["Signature-Input"], input)
		}
		if !verifies(pub, base, m["Signature"]) {
			t.Errorf("%s: signature doesn't verify", path)
		}
	}
}

func TestNonceIsFreshAndRandom(t *testing.T) {
	fb, _ := newFake(t)
	s := NewSigner(
		fb,
		agent,
		Cover{Nonce: true},
		"K",
		func() time.Time { return time.Unix(1795425007, 0) },
	)
	nonce := regexp.MustCompile(`;nonce="([A-Za-z0-9_-]{43})";`)
	seen := map[string]bool{}
	for range 2 {
		hs, err := s.Headers(context.Background(), req("example.com"))
		if err != nil {
			t.Fatal(err)
		}
		m := nonce.FindStringSubmatch(hmap(hs)["Signature-Input"])
		if m == nil {
			t.Fatalf("no 32-byte base64url nonce in %q", hmap(hs)["Signature-Input"])
		}
		seen[m[1]] = true
	}
	if len(seen) != 2 {
		t.Error("two signatures share a nonce")
	}
}

func TestNonceReadFailureRefuses(t *testing.T) {
	orig := randRead
	t.Cleanup(func() { randRead = orig })
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }

	fb, _ := newFake(t)
	s := NewSigner(
		fb,
		agent,
		Cover{Nonce: true},
		"K",
		func() time.Time { return time.Unix(1795425007, 0) },
	)
	if _, err := s.Headers(context.Background(), req("example.com")); err == nil {
		t.Error("signed without a nonce")
	}
	if fb.calls.Load() != 0 {
		t.Errorf("backend called %d times", fb.calls.Load())
	}
}

// Guards: I3
func TestRequestValid(t *testing.T) {
	if !req("example.com").Valid() {
		t.Error("a plain request is not valid")
	}
	for _, set := range []func(*Request){
		func(r *Request) { r.Path = "/a\x01b" },
		func(r *Request) { r.Path = "/caf\xc3\xa9" },
		func(r *Request) { r.Received = "a b" },
		func(r *Request) { r.Method = "GET\n" },
	} {
		r := req("example.com")
		set(&r)
		if r.Valid() {
			t.Errorf("%+v is valid", r)
		}
	}
}
