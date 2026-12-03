package robots

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gateway stands in for Envoy's internal listener: it serves absolute-form
// requests on a unix socket and hands them to h.
func gateway(t *testing.T, h http.HandlerFunc) *HTTPFetcher {
	t.Helper()
	// t.TempDir() can exceed the unix socket path limit on macOS.
	dir, err := os.MkdirTemp("", "robots") //nolint:usetesting // see above
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return &HTTPFetcher{
		Socket:        sock,
		SchemeHeader:  "x-route-scheme",
		RefusalHeader: "X-Refusal",
	}
}

func TestFetchRequestShape(t *testing.T) {
	type seen struct{ uri, host, scheme string }
	got := make(chan seen, 2)
	f := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.RequestURI, r.Host, r.Header.Get("X-Route-Scheme")}
		w.Header().Set("Cache-Control", "public, Max-Age=7200")
		fmt.Fprint(w, "User-agent: *\nDisallow: /x\n")
	})
	ctx := context.Background()

	res, err := f.Fetch(ctx, Origin{Scheme: "https", Authority: "example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{"http://example.com/robots.txt", "example.com", ""}) {
		t.Errorf("https origin: request %+v", s)
	}
	if res.Status != 200 || !res.HasMaxAge || res.MaxAge != 2*time.Hour ||
		!strings.Contains(string(res.Body), "Disallow: /x") {
		t.Errorf("result %+v", res)
	}

	if _, err := f.Fetch(
		ctx,
		Origin{Scheme: "http", Authority: "example.com:8080"},
		"",
	); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{"http://example.com:8080/robots.txt", "example.com:8080", "http"}) {
		t.Errorf("http origin: request %+v", s)
	}
}

func TestFetchEdgeCases(t *testing.T) {
	big := "User-agent: *\nDisallow: /early\n" + strings.Repeat(
		"#"+strings.Repeat("x", 1022)+"\n",
		2048,
	) + "Disallow: /late\n"
	f := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		scheme := r.Header.Get("X-Route-Scheme")
		switch {
		case r.Host == "old.example" && scheme == "":
			http.Redirect(w, r, "http://new.example/robots.txt", http.StatusMovedPermanently)
		case r.Host == "new.example" && scheme == "http":
			http.Redirect(w, r, "https://final.example/robots.txt", http.StatusFound)
		case r.Host == "final.example" && scheme == "":
			fmt.Fprint(w, "User-agent: ExampleBot\nDisallow: /moved\n")
		case strings.HasPrefix(r.Host, "loop"):
			var n int
			fmt.Sscanf(r.Host, "loop%d.example", &n)
			if n >= 10 {
				http.NotFound(w, r)
				return
			}
			http.Redirect(
				w,
				r,
				fmt.Sprintf("https://loop%d.example/robots.txt", n+1),
				http.StatusFound,
			)
		case r.Host == "rel.example":
			http.Redirect(w, r, "//rel2.example/robots.txt#top", http.StatusFound)
		case r.Host == "rel2.example":
			fmt.Fprint(w, "User-agent: *\nDisallow: /rel\n")
		case r.Host == "refused.example":
			w.Header().Set("X-Refusal", "destination not allowed")
			http.Error(w, "refused", http.StatusForbidden)
		case r.Host == "oneline.example":
			fmt.Fprint(w, "User-agent: * Disallow: /"+strings.Repeat("x", 2<<20))
		case r.Host == "big.example":
			fmt.Fprint(w, big)
		case r.Host == "html.example":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(
				w,
				"<!doctype html><html><head><title>Home</title></head><body>Welcome</body></html>",
			)
		default:
			http.NotFound(w, r)
		}
	})
	clk := newClock()
	c := NewCache(f, agent, 1<<20, clk.now)
	ctx := context.Background()
	o := func(h string) Origin { return Origin{Scheme: "https", Authority: h} }

	t.Run("redirect to another host", func(t *testing.T) {
		if got, _ := c.Check(ctx, o("old.example"), "/moved/x"); got != Disallowed {
			t.Errorf("Check = %v, want Disallowed", got)
		}
		if got, _ := c.Check(ctx, o("old.example"), "/other"); got != Allowed {
			t.Errorf("Check = %v, want Allowed", got)
		}
	})
	t.Run("scheme-relative redirect", func(t *testing.T) {
		if got, _ := c.Check(ctx, o("rel.example"), "/rel"); got != Disallowed {
			t.Errorf("Check = %v, want Disallowed", got)
		}
	})
	t.Run("five redirects are followed", func(t *testing.T) {
		res, err := f.Fetch(ctx, o("loop5.example"), "")
		if err != nil || res.Status != 404 {
			t.Errorf("Fetch = %+v, %v; want the 404 at loop10", res, err)
		}
	})
	t.Run("six redirects are unreachable", func(t *testing.T) {
		if _, err := f.Fetch(ctx, o("loop4.example"), ""); err == nil {
			t.Error("Fetch: want an error after 6 redirects")
		}
		if got, _ := c.Check(ctx, o("loop4.example"), "/"); got != Unavailable {
			t.Errorf("Check = %v, want Unavailable", got)
		}
	})
	t.Run("body cut at 500 KiB", func(t *testing.T) {
		res, err := f.Fetch(ctx, o("big.example"), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Body) > 500<<10 {
			t.Errorf("body %d bytes, want <= %d", len(res.Body), 500<<10)
		}
		if got, _ := c.Check(ctx, o("big.example"), "/early"); got != Disallowed {
			t.Errorf("Check(/early) = %v, want Disallowed", got)
		}
		if got, _ := c.Check(ctx, o("big.example"), "/late"); got != Allowed {
			t.Errorf("Check(/late) = %v, want Allowed", got)
		}
	})
	t.Run("gateway refusal is a failure, not a 4xx", func(t *testing.T) {
		if _, err := f.Fetch(ctx, o("refused.example"), ""); err == nil {
			t.Error("Fetch: want an error")
		}
		if got, _ := c.Check(ctx, o("refused.example"), "/"); got != Unavailable {
			t.Errorf("Check = %v, want Unavailable", got)
		}
	})
	t.Run("no newline before the cut parses nothing", func(t *testing.T) {
		res, err := f.Fetch(ctx, o("oneline.example"), "")
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Body) != 0 {
			t.Errorf("body %d bytes, want none", len(res.Body))
		}
		if got, _ := c.Check(ctx, o("oneline.example"), "/"); got != Allowed {
			t.Errorf("Check = %v, want Allowed", got)
		}
	})
	t.Run("HTML 200 allows", func(t *testing.T) {
		if got, _ := c.Check(ctx, o("html.example"), "/a"); got != Allowed {
			t.Errorf("Check = %v, want Allowed", got)
		}
	})
}

func TestFetchUnreachableSocket(t *testing.T) {
	f := &HTTPFetcher{Socket: filepath.Join(os.TempDir(), "robots-no-such-socket")}
	if _, err := f.Fetch(
		context.Background(),
		Origin{Scheme: "https", Authority: "example.com"},
		"",
	); err == nil {
		t.Fatal("Fetch: want an error")
	}
}

// Guards: I1
//
// A fetcher that couldn't tell a gateway refusal from the origin's 4xx, which
// allows everything, fetches nothing.
func TestFetchNeedsHeaderNames(t *testing.T) {
	var hits atomic.Int32
	f := gateway(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "refused", http.StatusForbidden)
	})
	for _, g := range []*HTTPFetcher{
		{Socket: f.Socket, SchemeHeader: f.SchemeHeader},
		{Socket: f.Socket, RefusalHeader: f.RefusalHeader},
	} {
		if _, err := g.Fetch(
			context.Background(),
			Origin{Scheme: "https", Authority: "example.com"},
			"",
		); err == nil {
			t.Errorf("%+v fetched", g)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests sent", hits.Load())
	}
}

// Guards: C4
// A hop of a robots.txt fetch skips robots.txt and pacing, so a redirect may
// lead only to another /robots.txt, never to a page an origin chooses.
func TestFetchRedirectOnlyToRobotsTxt(t *testing.T) {
	targets := map[string]string{
		"page.example":     "https://victim.example/admin",
		"query.example":    "https://victim.example/robots.txt?x=1",
		"empty-q.example":  "https://victim.example/robots.txt?",
		"case.example":     "https://victim.example/Robots.txt",
		"relative.example": "/private",
	}
	var fetched atomic.Int32
	f := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		fetched.Add(1)
		if to, ok := targets[r.Host]; ok {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		fmt.Fprint(w, "User-agent: *\nAllow: /\n")
	})
	for host, to := range targets {
		fetched.Store(0)
		if _, err := f.Fetch(
			context.Background(),
			Origin{Scheme: "https", Authority: host},
			"",
		); err == nil {
			t.Errorf("%s: followed", to)
		}
		if n := fetched.Load(); n != 1 {
			t.Errorf("%s: %d requests", to, n)
		}
	}
}

// A refetch names the copy it holds by its ETag, and a 304 comes back as
// one, with the ETag and the max-age it carries. An ETag means something to
// the server that gave it: one from behind a redirect is not kept, and none
// is sent on after a redirect. One that is too long, or that a header can't
// carry, is not kept either.
func TestFetchConditional(t *testing.T) {
	type seen struct{ host, etag, since string }
	got := make(chan seen, 4)
	f := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Host, r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since")}
		switch {
		case r.Host == "moved.example":
			w.Header().Set("Location", "http://example.com/robots.txt")
			w.WriteHeader(http.StatusMovedPermanently)
		case r.Host == "long.example":
			w.Header().Set("ETag", `"`+strings.Repeat("a", maxETag)+`"`)
			fmt.Fprint(w, "User-agent: *\nDisallow: /x\n")
		case r.Header.Get("If-None-Match") == `"v1"`:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Cache-Control", "max-age=7200")
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Last-Modified", "Tue, 01 Dec 2026 10:00:00 GMT")
			fmt.Fprint(w, "User-agent: *\nDisallow: /x\n")
		}
	})
	ctx := context.Background()
	o := func(host string) Origin { return Origin{Scheme: "https", Authority: host} }

	res, err := f.Fetch(ctx, o("example.com"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{host: "example.com"}) {
		t.Errorf("a first fetch sent %+v", s)
	}
	if res.Status != 200 || res.ETag != `"v1"` {
		t.Errorf("first fetch: %d, ETag %s", res.Status, res.ETag)
	}

	res, err = f.Fetch(ctx, o("example.com"), `"v1"`)
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{host: "example.com", etag: `"v1"`}) {
		t.Errorf("a refetch sent %+v", s)
	}
	if res.Status != http.StatusNotModified || len(res.Body) != 0 || res.ETag != `"v1"` ||
		!res.HasMaxAge || res.MaxAge != 2*time.Hour {
		t.Errorf("refetch: %+v", res)
	}

	// Through a redirect: the ETag goes to the origin asked, not to the
	// server it redirects to, whose file comes back whole and without one.
	res, err = f.Fetch(ctx, o("moved.example"), `"v1"`)
	if err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != (seen{host: "moved.example", etag: `"v1"`}) {
		t.Errorf("a refetch sent the origin %+v", s)
	}
	if s := <-got; s != (seen{host: "example.com"}) {
		t.Errorf("a refetch sent the server behind a redirect %+v", s)
	}
	if res.Status != 200 || res.ETag != "" || len(res.Body) == 0 {
		t.Errorf("redirected refetch: %d, ETag %s, %d bytes", res.Status, res.ETag, len(res.Body))
	}

	res, err = f.Fetch(ctx, o("long.example"), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.ETag != "" {
		t.Errorf("an ETag over %d bytes was kept", maxETag)
	}
	if keepable("a\x00b") != "" || keepable("\xc3\xa9") != "" || keepable(`W/"v 1"`) != `W/"v 1"` {
		t.Error("keepable keeps a byte a header can't carry, or drops a valid one")
	}
}

// A 304 answers the fetch that named a copy. A Location on it, as an origin
// that sets one on every answer sends, doesn't make it a redirect.
func TestFetchNotModifiedIsNoRedirect(t *testing.T) {
	var requests atomic.Int32
	f := gateway(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", "http://other.example/robots.txt")
		w.WriteHeader(http.StatusNotModified)
	})
	res, err := f.Fetch(
		context.Background(),
		Origin{Scheme: "https", Authority: "example.com"},
		`"v1"`,
	)
	if err != nil || res.Status != http.StatusNotModified || requests.Load() != 1 {
		t.Errorf("Fetch = %+v, %v after %d requests; want the 304", res, err, requests.Load())
	}
}
