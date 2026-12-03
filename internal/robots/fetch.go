package robots

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/matchory/crawl-signer/internal/authority"
)

const (
	maxRedirects = 5
	robotsPath   = "/robots.txt"
	// maxBody is RFC 9309's minimum parse limit; bytes past it are dropped.
	maxBody = 500 << 10
	// maxDrain is how much of a discarded body is read so the connection can be reused.
	maxDrain = 4 << 10
	// maxETag is the longest ETag kept: every cached origin holds one, and a
	// refetch sends it back.
	maxETag     = 256
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// ErrRefused marks a fetch the gateway itself refused, which points at its
// configuration rather than at the origin.
var ErrRefused = errors.New("gateway refused")

// HTTPFetcher fetches robots.txt through Envoy's internal listener on Socket,
// so the fetch leaves through the same egress (and signing) as the crawl.
type HTTPFetcher struct {
	Socket string
	// SchemeHeader is sent as "http" for a plain-http origin; Envoy routes
	// a request without it over https.
	SchemeHeader string
	// RefusalHeader marks a response the gateway made itself, not the
	// origin's.
	RefusalHeader string

	once   sync.Once
	client *http.Client
}

var envoyProxy = &url.URL{Scheme: schemeHTTP, Host: "envoy"}

// Fetch requests http://<authority>/robots.txt in absolute form; the gateway
// upgrades it to https unless SchemeHeader says http. etag goes out as
// If-None-Match, to the origin itself only: an ETag means something to the
// server that gave it, so one from behind a redirect is neither kept nor
// sent, and a redirected fetch is always of the file.
func (f *HTTPFetcher) Fetch(ctx context.Context, o Origin, etag string) (Result, error) {
	// Without RefusalHeader, a refusal by the gateway would read as the
	// origin's 4xx, which allows everything.
	if f.SchemeHeader == "" || f.RefusalHeader == "" {
		return Result{}, errors.New("robots.txt fetcher: scheme or refusal header not set")
	}
	client := f.httpClient()
	target := &url.URL{Scheme: o.Scheme, Host: o.Authority, Path: robotsPath}
	for hop := 0; ; hop++ {
		if hop > 0 {
			etag = ""
		}
		resp, err := f.get(ctx, client, target, etag)
		if err != nil {
			return Result{}, err
		}
		if reason := resp.Header.Get(f.RefusalHeader); reason != "" {
			discard(resp)
			return Result{}, fmt.Errorf(
				"robots.txt for %s: %w: %s",
				o.Authority,
				ErrRefused,
				reason,
			)
		}
		loc := resp.Header.Get("Location")
		// A 304 with a Location still answers the fetch: following it would
		// turn an unchanged robots.txt into a failed fetch.
		if resp.StatusCode < 300 || resp.StatusCode >= 400 ||
			resp.StatusCode == http.StatusNotModified || loc == "" {
			return read(resp, hop == 0)
		}
		discard(resp)
		if hop == maxRedirects {
			return Result{}, fmt.Errorf(
				"robots.txt for %s: more than %d redirects",
				o.Authority,
				maxRedirects,
			)
		}
		next, ok := redirectTarget(target, loc)
		if !ok {
			return Result{}, fmt.Errorf("robots.txt for %s: bad redirect %q", o.Authority, loc)
		}
		target = next
	}
}

// redirectTarget resolves a redirect of a robots.txt fetch. A hop is an
// internal request: signed, and neither checked against robots.txt nor
// paced. So it may only fetch another /robots.txt; otherwise any site the bot
// crawls could send it anywhere.
func redirectTarget(from *url.URL, loc string) (*url.URL, bool) {
	next, err := from.Parse(loc)
	if err != nil || (next.Scheme != schemeHTTP && next.Scheme != schemeHTTPS) ||
		next.EscapedPath() != robotsPath || next.RawQuery != "" || next.ForceQuery {
		return nil, false
	}
	auth := authority.Canonical(next.Scheme, next.Host)
	if auth == "" {
		return nil, false
	}
	next.Host, next.Fragment, next.RawFragment = auth, "", ""
	return next, true
}

func (f *HTTPFetcher) httpClient() *http.Client {
	f.once.Do(func() {
		var d net.Dialer
		f.client = &http.Client{
			// Go writes absolute-form request targets only to a proxy, so
			// the socket poses as one.
			Transport: &http.Transport{
				Proxy: func(*http.Request) (*url.URL, error) { return envoyProxy, nil },
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return d.DialContext(ctx, "unix", f.Socket)
				},
				// Every fetch goes to the one proxy host.
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	})
	return f.client
}

func (f *HTTPFetcher) get(
	ctx context.Context,
	client *http.Client,
	target *url.URL,
	etag string,
) (*http.Response, error) {
	wire := *target
	wire.Scheme = schemeHTTP
	wire.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wire.String(), nil)
	if err != nil {
		return nil, err
	}
	if target.Scheme == schemeHTTP {
		req.Header.Set(f.SchemeHeader, schemeHTTP)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	return client.Do(req)
}

// read returns the response as a Result, with its ETag if direct says the
// origin itself gave it, not a server it redirected to.
func read(resp *http.Response, direct bool) (Result, error) {
	r := Result{Status: resp.StatusCode}
	r.MaxAge, r.HasMaxAge = maxAge(resp.Header.Values("Cache-Control"))
	if direct {
		r.ETag = keepable(resp.Header.Get("ETag"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		discard(resp)
		return r, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Result{}, err
	}
	if len(body) > maxBody {
		// Drop the partial last line so a cut pattern cannot become a rule.
		body = body[:maxBody]
		body = body[:bytes.LastIndexAny(body, "\r\n")+1]
	}
	r.Body = body
	return r, nil
}

// keepable returns an ETag that can be kept and sent back, or "": one too
// long to keep for every origin, or with a byte a header value can't carry,
// is dropped, and the next fetch is of the file.
func keepable(v string) string {
	if len(v) > maxETag {
		return ""
	}
	for i := range len(v) {
		if v[i] < ' ' || v[i] >= 0x7f {
			return ""
		}
	}
	return v
}

func discard(resp *http.Response) {
	_, _ = io.CopyN(io.Discard, resp.Body, maxDrain)
	_ = resp.Body.Close()
}

func maxAge(values []string) (time.Duration, bool) {
	for _, v := range values {
		for d := range strings.SplitSeq(v, ",") {
			name, val, ok := strings.Cut(strings.TrimSpace(d), "=")
			if !ok || !strings.EqualFold(name, "max-age") {
				continue
			}
			secs, err := strconv.ParseInt(strings.Trim(val, `"`), 10, 64)
			if err != nil || secs < 0 {
				continue
			}
			return time.Duration(min(secs, int64(maxTTL/time.Second))) * time.Second, true
		}
	}
	return 0, false
}
