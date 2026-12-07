package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
		Cover{Components: []string{"@target-uri", "@method", "@query", "@path"}, Nonce: true},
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
	all := Cover{Components: Order}
	for _, c := range []struct {
		r         Request
		id, value string
	}{
		{Request{Method: "GET", Scheme: "https", Authority: "a.example", Received: "a.example", Path: "/page"}, "@path", "/page"},
		{Request{Method: "GET", Scheme: "https", Authority: "a.example", Received: "a.example", Path: "/page"}, "@query", "?"},
		{Request{Method: "GET", Scheme: "https", Authority: "a.example", Received: "a.example", Path: "/page?"}, "@query", "?"},
		{Request{Method: "GET", Scheme: "https", Authority: "a.example", Received: "a.example", Path: "/p?a=1?b"}, "@query", "?a=1?b"},
		{Request{Method: "GET", Scheme: "https", Authority: "a.example", Received: "a.example", Path: ""}, "@path", "/"},
		{Request{Method: "HEAD", Scheme: "https", Authority: "a.example", Received: "a.example", Path: "/"}, "@method", "HEAD"},
		{Request{Method: "GET", Scheme: "http", Authority: "a.example", Received: "a.example", Path: "/x?y"}, "@target-uri", "http://a.example/x?y"},
	} {
		base, _ := Base(c.r, agent, all, "K", "", 1, 2)
		if got := line(base, c.id); got != c.value {
			t.Errorf("%+v: %s is %q, want %q", c.r, c.id, got, c.value)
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
	base, _ := Base(r, agent, Cover{Components: []string{"@target-uri"}}, "K", "", 1, 2)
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
		base, input := Base(r, agent, cover, "K", "", 1795425007, 1795425067)
		if m["Signature-Input"] != input {
			t.Errorf("%s: Signature-Input %q, want %q", path, m["Signature-Input"], input)
		}
		sig, err := base64.StdEncoding.DecodeString(
			strings.TrimSuffix(strings.TrimPrefix(m["Signature"], "sig1=:"), ":"),
		)
		if err != nil || !ed25519.Verify(pub, []byte(base), sig) {
			t.Errorf("%s: signature doesn't verify (%v)", path, err)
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
