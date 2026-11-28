package extproc

import (
	"errors"
	"regexp"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/matchory/crawl-signer/internal/robots"
)

// response builds a response-headers message.
func response(kv ...string) *extprocv3.ProcessingRequest {
	var hs []*corev3.HeaderValue
	for i := 0; i < len(kv); i += 2 {
		hs = append(hs, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
	}
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &extprocv3.HttpHeaders{Headers: &corev3.HeaderMap{Headers: hs}},
	}}
}

// exchange runs one stream with a request and its response, and returns
// the answer to the response.
func (f *fixture) exchange(
	t *testing.T,
	req, resp *extprocv3.ProcessingRequest,
) *extprocv3.ProcessingResponse {
	t.Helper()
	s := &fakeStream{in: []*extprocv3.ProcessingRequest{req, resp}}
	if err := f.srv.Process(s); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(s.out) != 2 || s.out[1].GetResponseHeaders() == nil {
		t.Fatalf("got %v, want two answers, the second to response headers", s.out)
	}
	return s.out[1]
}

// cooldownOf returns the cooldown header a response sets, "" for none, and
// fails on any other mutation.
func cooldownOf(t *testing.T, r *extprocv3.ProcessingResponse) string {
	t.Helper()
	var hs []*corev3.HeaderValueOption
	if ir := r.GetImmediateResponse(); ir != nil {
		hs = ir.GetHeaders().GetSetHeaders()
	} else {
		cr := r.GetResponseHeaders().GetResponse()
		if cr.GetStatus() != extprocv3.CommonResponse_CONTINUE || cr.GetBodyMutation() != nil ||
			len(cr.GetHeaderMutation().GetRemoveHeaders()) != 0 {
			t.Fatalf("the response is changed beyond a header: %v", cr)
		}
		hs = cr.GetHeaderMutation().GetSetHeaders()
	}
	var got string
	for _, h := range hs {
		switch h.GetHeader().GetKey() {
		case cooldownHeader:
			got = string(h.GetHeader().GetRawValue())
		case cfg.RefusalHeader:
		default:
			t.Errorf("sets %s", h.GetHeader().GetKey())
		}
	}
	return got
}

// cooldownMeta returns the cooldown fields of the response's metadata.
func cooldownMeta(r *extprocv3.ProcessingResponse) map[string]string {
	got := map[string]string{}
	ns := r.GetDynamicMetadata().GetFields()["crawl"].GetStructValue().GetFields()
	for _, k := range []string{"cooldown_until", "cooldown_scope", "cooldown_domain", "cooldown_path"} {
		if v, ok := ns[k]; ok {
			got[k] = v.GetStringValue()
		}
	}
	return got
}

var cooldownValue = regexp.MustCompile(`^until=(\S+); scope=(domain|path); `)

// untilOf checks that a cooldown header's until is 14 to 28 days after now.
func untilOf(t *testing.T, value string) time.Time {
	t.Helper()
	m := cooldownValue.FindStringSubmatch(value)
	if m == nil {
		t.Fatalf("cooldown %q", value)
	}
	until, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		t.Fatal(err)
	}
	if d := until.Sub(now); d < 14*24*time.Hour || d > 28*24*time.Hour {
		t.Errorf("until %s is %v after now", until, d)
	}
	return until
}

func TestCooldownOnDenial(t *testing.T) {
	for _, c := range []struct {
		name    string
		headers []string
		want    bool
	}{
		{"200", []string{":status", "200"}, false},
		{"401", []string{":status", "401"}, true},
		{"402", []string{":status", "402"}, true},
		{"403", []string{":status", "403"}, true},
		{"451", []string{":status", "451"}, true},
		{"404", []string{":status", "404"}, false},
		{"429", []string{":status", "429"}, false},
		{"503", []string{":status", "503"}, false},
		{"challenge on 200", []string{":status", "200", "cf-mitigated", "challenge"}, true},
		{"challenge on 503", []string{":status", "503", "CF-Mitigated", "Challenge"}, true},
		{"other mitigation", []string{":status", "200", "cf-mitigated", "managed"}, false},
	} {
		f := newFixture()
		r := f.exchange(t, request(callerAddr, ":authority", "www.Example.com", ":path", "/a/b"),
			response(c.headers...))
		got := cooldownOf(t, r)
		if !c.want {
			if got != "" || len(cooldownMeta(r)) != 0 {
				t.Errorf("%s: cooldown %q, metadata %v", c.name, got, cooldownMeta(r))
			}
			continue
		}
		until := untilOf(t, got)
		if want := "until=" + until.Format(
			time.RFC3339,
		) + "; scope=domain; domain=example.com"; got != want {
			t.Errorf("%s: cooldown %q, want %q", c.name, got, want)
		}
		md := cooldownMeta(r)
		want := map[string]string{
			"cooldown_until":  until.Format(time.RFC3339),
			"cooldown_scope":  "domain",
			"cooldown_domain": "example.com",
			"cooldown_path":   "",
		}
		if len(md) != len(want) {
			t.Errorf("%s: metadata %v, want %v", c.name, md, want)
		}
		for k, v := range want {
			if md[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, md[k], v)
			}
		}
	}
}

// Each denial draws its own until.
func TestCooldownUntilVaries(t *testing.T) {
	seen := map[string]bool{}
	for range 20 {
		f := newFixture()
		got := cooldownOf(t, f.exchange(t, request(callerAddr), response(":status", "403")))
		seen[untilOf(t, got).String()] = true
	}
	if len(seen) < 2 {
		t.Errorf("20 denials drew %d until", len(seen))
	}
}

// Only a caller's request that went out signed can declare one.
func TestNoCooldownWithoutSignedRequest(t *testing.T) {
	f := newFixture()
	r := f.exchange(t, internalListener(request("-", ":path", "/robots.txt")),
		response(":status", "403"))
	if got := cooldownOf(t, r); got != "" || r.GetDynamicMetadata() != nil {
		t.Errorf("internal fetch: cooldown %q, metadata %v", got, r.GetDynamicMetadata())
	}

	// A stream whose request was refused, as after a local reply.
	f = newFixture()
	f.signer.err = errors.New("transit down")
	r = f.exchange(t, request(callerAddr), response(":status", "403"))
	if got := cooldownOf(t, r); got != "" {
		t.Errorf("refused request: cooldown %q", got)
	}

	// Response headers without a request on the stream.
	f = newFixture()
	s := &fakeStream{in: []*extprocv3.ProcessingRequest{response(":status", "403")}}
	if err := f.srv.Process(s); err != nil {
		t.Fatal(err)
	}
	if got := cooldownOf(t, s.out[0]); got != "" {
		t.Errorf("no request: cooldown %q", got)
	}
}

// A cooldown crawl-signer can't scope leaves the origin's answer as it is,
// instead of failing the stream, which Envoy would turn into a 5xx.
func TestResponseErrorPassesThrough(t *testing.T) {
	f := newFixture()
	r := f.exchange(t, request(callerAddr, ":authority", "suffix.example", ":path", "/"),
		response(":status", "403"))
	if got := cooldownOf(t, r); got != "" || r.GetDynamicMetadata() != nil ||
		r.GetResponseHeaders().GetResponse() != nil {
		t.Errorf("got %v", r)
	}
}

func TestRobotsCooldown(t *testing.T) {
	for _, c := range []struct {
		name, host, rule, path string
		want                   string // the header after until, "" for none
		md                     map[string]string
	}{
		{
			name: "prefix", host: "www.example.com", rule: "/private", path: "/private/x?y=1",
			want: "scope=path; host=www.example.com; path=/private",
			md: map[string]string{
				"cooldown_scope": "path", "cooldown_domain": "example.com", "cooldown_path": "/private",
			},
		},
		{
			name: "escaped", host: "www.example.com", rule: "/a;b, c", path: "/a;b, c",
			want: "scope=path; host=www.example.com; path=/a%3Bb%2C%20c",
			md: map[string]string{
				"cooldown_scope": "path", "cooldown_domain": "example.com", "cooldown_path": "/a;b, c",
			},
		},
		{
			name: "wildcard widens", host: "www.example.com", rule: "/*.pdf", path: "/a.pdf",
			want: "scope=domain; domain=example.com",
			md: map[string]string{
				"cooldown_scope": "domain", "cooldown_domain": "example.com", "cooldown_path": "",
			},
		},
		{
			name: "end anchor widens", host: "www.example.com", rule: "/a$", path: "/a",
			want: "scope=domain; domain=example.com",
			md: map[string]string{
				"cooldown_scope": "domain", "cooldown_domain": "example.com", "cooldown_path": "",
			},
		},
		{
			// A path keeps to its host even where no domain can be named.
			name: "suffix host", host: "suffix.example", rule: "/", path: "/",
			want: "scope=path; host=suffix.example; path=/",
			md: map[string]string{
				"cooldown_scope": "path", "cooldown_domain": "suffix.example", "cooldown_path": "/",
			},
		},
		{name: "suffix host, wildcard", host: "suffix.example", rule: "/*", path: "/"},
	} {
		f := newFixture()
		f.robots.outcome, f.robots.rule = robots.Disallowed, c.rule
		r := f.run(t, request(callerAddr, ":authority", c.host, ":path", c.path))
		assertRefusal(t, r, 403, "robots")
		got := cooldownOf(t, r)
		md := cooldownMeta(r)
		if c.want == "" {
			if got != "" || len(md) != 0 {
				t.Errorf("%s: cooldown %q, metadata %v", c.name, got, md)
			}
			continue
		}
		until := untilOf(t, got)
		if want := "until=" + until.Format(time.RFC3339) + "; " + c.want; got != want {
			t.Errorf("%s: cooldown %q, want %q", c.name, got, want)
		}
		c.md["cooldown_until"] = until.Format(time.RFC3339)
		if len(md) != len(c.md) {
			t.Errorf("%s: metadata %v, want %v", c.name, md, c.md)
		}
		for k, v := range c.md {
			if md[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, md[k], v)
			}
		}
	}

	// robots.txt that can't be had says nothing about the origin's wishes.
	f := newFixture()
	f.robots.outcome = robots.Unavailable
	r := f.run(t, request(callerAddr))
	assertRefusal(t, r, 403, "robots-unavailable")
	if got := cooldownOf(t, r); got != "" || len(cooldownMeta(r)) != 0 {
		t.Errorf("robots-unavailable: cooldown %q, metadata %v", got, cooldownMeta(r))
	}
}

func TestCooldownMetadataUntilIsRFC3339(t *testing.T) {
	f := newFixture()
	md := cooldownMeta(f.exchange(t, request(callerAddr), response(":status", "403")))
	// The access log's consumers match the start of an RFC 3339 date-time.
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(md["cooldown_until"]) {
		t.Errorf("cooldown_until %q", md["cooldown_until"])
	}
}
