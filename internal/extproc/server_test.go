package extproc

import (
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/rules"
	"github.com/matchory/crawl-signer/internal/sign"
)

type fakeStream struct {
	grpc.ServerStream
	in  []*extprocv3.ProcessingRequest
	out []*extprocv3.ProcessingResponse
}

func (f *fakeStream) Context() context.Context { return context.Background() }

func (f *fakeStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if len(f.in) == 0 {
		return nil, io.EOF
	}
	r := f.in[0]
	f.in = f.in[1:]
	return r, nil
}

func (f *fakeStream) Send(r *extprocv3.ProcessingResponse) error {
	f.out = append(f.out, r)
	return nil
}

type robotsCall struct {
	origin robots.Origin
	path   string
}

type fakeRobots struct {
	mu      sync.Mutex
	outcome robots.Outcome
	rule    string
	calls   []robotsCall
	wait    time.Duration
	paced   []robots.Origin
	held    time.Duration
	holds   []hold
	// Errors the pacer methods return, as a shared store can.
	heldErr, paceErr, holdErr error
}

type hold struct {
	origin robots.Origin
	d      time.Duration
}

func (f *fakeRobots) Check(
	_ context.Context,
	o robots.Origin,
	path string,
) (robots.Outcome, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, robotsCall{o, path})
	return f.outcome, f.rule
}

func (f *fakeRobots) Hold(_ context.Context, o robots.Origin, d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.holds = append(f.holds, hold{o, d})
	return f.holdErr
}

func (f *fakeRobots) Held(context.Context, robots.Origin) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held, f.heldErr
}

func (f *fakeRobots) Pace(_ context.Context, o robots.Origin) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paced = append(f.paced, o)
	return f.wait, f.paceErr
}

type fakeSigner struct {
	err   error
	empty bool
	calls []string
	reqs  []sign.Request
}

func (f *fakeSigner) Headers(_ context.Context, r sign.Request) ([]rules.Header, error) {
	f.calls = append(f.calls, r.Authority)
	f.reqs = append(f.reqs, r)
	if f.err != nil || f.empty {
		return nil, f.err
	}
	return []rules.Header{
		{Name: "Signature-Agent", Value: `"https://bot.example.com"`},
		{Name: "Signature-Input", Value: "sig1=(...)"},
		{Name: "Signature", Value: "sig1=:" + r.Authority + ":"},
	}, nil
}

var cfg = Options{
	UserAgent: "Mozilla/5.0 (compatible; ExampleBot/1.0)", From: "bot@example.com",
	SchemeHeader: "x-route-scheme", RefusalHeader: "x-refusal", KeyID: "K",
}

type fixture struct {
	robots *fakeRobots
	signer *fakeSigner
	srv    *Server
}

func newFixture() *fixture {
	f := &fixture{
		robots: &fakeRobots{outcome: robots.Allowed},
		signer: &fakeSigner{},
	}
	f.srv = New(cfg, f.robots, f.robots, f.signer)
	return f
}

// request builds a request-headers message.
func request(kv ...string) *extprocv3.ProcessingRequest {
	base := map[string]string{
		":method":    "GET",
		":scheme":    "http",
		":authority": "example.com",
		":path":      "/a",
	}
	var hs []*corev3.HeaderValue
	for i := 0; i < len(kv); i += 2 {
		if _, ok := base[kv[i]]; ok {
			base[kv[i]] = kv[i+1]
			continue
		}
		hs = append(hs, &corev3.HeaderValue{Key: kv[i], RawValue: []byte(kv[i+1])})
	}
	for _, k := range []string{":path", ":authority", ":scheme", ":method"} {
		hs = append([]*corev3.HeaderValue{{Key: k, RawValue: []byte(base[k])}}, hs...)
	}
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{
		RequestHeaders: &extprocv3.HttpHeaders{
			Headers:     &corev3.HeaderMap{Headers: hs},
			EndOfStream: true,
		},
	}}
}

// withAttribute sets the request attribute name of r to v.
func withAttribute(
	r *extprocv3.ProcessingRequest,
	name string,
	v *structpb.Value,
) *extprocv3.ProcessingRequest {
	if r.Attributes == nil {
		r.Attributes = map[string]*structpb.Struct{
			"envoy.filters.http.ext_proc": {Fields: map[string]*structpb.Value{}},
		}
	}
	r.Attributes["envoy.filters.http.ext_proc"].Fields[name] = v
	return r
}

// internalListener marks r as arriving on Envoy's internal listener, as
// Envoy 1.39 and 1.40 send it: the expression, evaluated to a bool.
func internalListener(r *extprocv3.ProcessingRequest) *extprocv3.ProcessingRequest {
	return withAttribute(r, InternalAttribute, structpb.NewBoolValue(true))
}

func (f *fixture) run(t *testing.T, r *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	t.Helper()
	s := &fakeStream{in: []*extprocv3.ProcessingRequest{r}}
	if err := f.srv.Process(s); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(s.out) != 1 {
		t.Fatalf("got %d responses, want 1", len(s.out))
	}
	return s.out[0]
}

func meta(t *testing.T, r *extprocv3.ProcessingResponse) map[string]*structpb.Value {
	t.Helper()
	ns := r.GetDynamicMetadata().GetFields()["crawl"].GetStructValue()
	if ns == nil {
		t.Fatalf("no crawl metadata in %v", r)
	}
	return ns.GetFields()
}

func assertRefusal(t *testing.T, r *extprocv3.ProcessingResponse, status int, reason string) {
	t.Helper()
	ir := r.GetImmediateResponse()
	if ir == nil {
		t.Fatalf("want immediate response %d %s, got %v", status, reason, r)
	}
	if int(ir.GetStatus().GetCode()) != status {
		t.Errorf("status: got %d, want %d", ir.GetStatus().GetCode(), status)
	}
	var got string
	for _, h := range ir.GetHeaders().GetSetHeaders() {
		if strings.EqualFold(h.GetHeader().GetKey(), "X-Refusal") {
			got = string(h.GetHeader().GetRawValue())
		}
	}
	if got != reason {
		t.Errorf("refusal header: got %q, want %q", got, reason)
	}
	if v := meta(t, r)["verdict"].GetStringValue(); v != reason {
		t.Errorf("verdict: got %q, want %q", v, reason)
	}
}

func mutation(
	t *testing.T,
	r *extprocv3.ProcessingResponse,
) (map[string]string, []string) {
	t.Helper()
	cr := r.GetRequestHeaders().GetResponse()
	if cr == nil || cr.GetStatus() != extprocv3.CommonResponse_CONTINUE {
		t.Fatalf("want CONTINUE request-headers response, got %v", r)
	}
	set := map[string]string{}
	for _, h := range cr.GetHeaderMutation().GetSetHeaders() {
		if h.GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			t.Errorf("%s: append action %v", h.GetHeader().GetKey(), h.GetAppendAction())
		}
		set[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
	}
	remove := slices.Clone(cr.GetHeaderMutation().GetRemoveHeaders())
	sort.Strings(remove)
	return set, remove
}

// Guards: I3
// A verifier rebuilds @target-uri from the authority as Envoy forwards it,
// so the signer gets that beside the normalised one.
func TestSignerGetsTheRequest(t *testing.T) {
	f := newFixture()
	f.run(t, request(":method", "HEAD", ":authority", "Example.com:443", ":path", "/a?b"))
	want := sign.Request{
		Method:    "HEAD",
		Scheme:    "https",
		Authority: "example.com",
		Received:  "Example.com:443",
		Path:      "/a?b",
	}
	if len(f.signer.reqs) != 1 || f.signer.reqs[0] != want {
		t.Errorf("signer got %+v, want %+v", f.signer.reqs, want)
	}
}

// Guards: I3
// The signature base is text: a byte outside visible ASCII in the path would
// end a line of it.
func TestPathOutsideVisibleASCIIRefused(t *testing.T) {
	f := newFixture()
	assertRefusal(t, f.run(t, request(":path", "/a\x01b")), 403, "target")
	if len(f.signer.calls) != 0 {
		t.Error("a path outside visible ASCII reached the signer")
	}
}

// Guards: C3
func TestRefusal(t *testing.T) {
	f := newFixture()
	r := f.run(t, request(":method", "POST"))
	assertRefusal(t, r, 405, "method")
	if len(f.robots.calls)+len(f.signer.calls) != 0 {
		t.Error("a refused request reached robots or the signer")
	}
}

// Guards: C3
// A body Envoy says follows is refused, whatever the headers claim.
func TestBodyAfterHeadersRefused(t *testing.T) {
	f := newFixture()
	r := request()
	r.GetRequestHeaders().EndOfStream = false
	assertRefusal(t, f.run(t, r), 413, "body")
	if len(f.robots.calls)+len(f.signer.calls) != 0 {
		t.Error("a request with a body reached robots or the signer")
	}
}

// Guards: C3
func TestHostnameDNSCantHoldRefused(t *testing.T) {
	for _, a := range []string{"a..b.example", strings.Repeat("a", 64) + ".example", "a.xn--.example"} {
		f := newFixture()
		assertRefusal(t, f.run(t, request(":authority", a)), 403, "target")
		if len(f.robots.calls)+len(f.signer.calls) != 0 {
			t.Errorf("%s reached robots or the signer", a)
		}
	}
}

// Guards: C1, I1
func TestRobotsRefusal(t *testing.T) {
	for _, c := range []struct {
		outcome robots.Outcome
		status  int
		reason  string
		rule    string
	}{{robots.Disallowed, 403, "robots", "/private"}, {robots.Unavailable, 503, "robots-unavailable", ""}} {
		f := newFixture()
		f.robots.outcome, f.robots.rule = c.outcome, c.rule
		r := f.run(t, request())
		assertRefusal(t, r, c.status, c.reason)
		if len(f.signer.calls) != 0 {
			t.Errorf("%s: signed a refused request", c.reason)
		}
		// The rule that disallowed the path, for the access log.
		got, ok := meta(t, r)["robots_rule"]
		if ok != (c.rule != "") || got.GetStringValue() != c.rule {
			t.Errorf("%s: robots_rule %v", c.reason, got)
		}
	}
}

// Guards: C2, I1
func TestCrawlDelayRefusal(t *testing.T) {
	for _, c := range []struct {
		wait  time.Duration
		retry string
	}{{10 * time.Second, "10"}, {1500 * time.Millisecond, "2"}, {time.Millisecond, "1"}} {
		f := newFixture()
		f.robots.wait = c.wait
		r := f.run(t, request())
		assertRefusal(t, r, 429, "crawl-delay")
		var got string
		for _, h := range r.GetImmediateResponse().GetHeaders().GetSetHeaders() {
			switch k := h.GetHeader().GetKey(); k {
			case "retry-after":
				got = string(h.GetHeader().GetRawValue())
			case cfg.RefusalHeader:
			default:
				t.Errorf("wait %v: the refusal sets %s", c.wait, k)
			}
		}
		if got != c.retry {
			t.Errorf("wait %v: retry-after %q, want %q", c.wait, got, c.retry)
		}
	}
}

// Guards: C2
//
// Only a request that goes out takes a slot, and internal fetches take none.
func TestPaceOnlyAllowed(t *testing.T) {
	for _, outcome := range []robots.Outcome{robots.Disallowed, robots.Unavailable} {
		f := newFixture()
		f.robots.outcome = outcome
		f.run(t, request())
		if len(f.robots.paced) != 0 {
			t.Errorf("%v: paced", outcome)
		}
	}
	f := newFixture()
	f.run(t, internalListener(request(":path", "/robots.txt")))
	if len(f.robots.paced) != 0 {
		t.Error("internal request paced")
	}
	// A request refused after robots.txt, for signing, sent nothing.
	f = newFixture()
	f.signer.err = errors.New("transit down")
	f.run(t, request())
	if len(f.robots.paced) != 0 {
		t.Error("a request refused for signing took a slot")
	}

	f = newFixture()
	f.run(t, request(":authority", "Example.com"))
	want := []robots.Origin{{Scheme: "https", Authority: "example.com"}}
	if !slices.Equal(f.robots.paced, want) {
		t.Errorf("paced %v, want %v", f.robots.paced, want)
	}
}

// Guards: C2
//
// A request the pacer can't decide on is refused, whichever check failed:
// it may be held, or too soon. One refused at the hold reaches neither
// robots.txt nor the key.
func TestPacingRefusal(t *testing.T) {
	f := newFixture()
	f.robots.heldErr = errors.New("store down")
	r := f.run(t, request())
	assertRefusal(t, r, 503, "pacing")
	if len(f.robots.calls)+len(f.signer.calls)+len(f.robots.paced) != 0 {
		t.Error("a request whose hold is unknown went on")
	}
	var got string
	for _, h := range r.GetImmediateResponse().GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == "retry-after" {
			got = string(h.GetHeader().GetRawValue())
		}
	}
	if got != "1" {
		t.Errorf("retry-after %q, want 1", got)
	}

	f = newFixture()
	f.robots.paceErr = errors.New("store down")
	assertRefusal(t, f.run(t, request()), 503, "pacing")

	// crawl-signer's own fetches aren't paced, so a pacer that fails doesn't
	// stop them.
	f = newFixture()
	f.robots.heldErr = errors.New("store down")
	f.robots.paceErr = errors.New("store down")
	mutation(t, f.run(t, internalListener(request(":path", "/robots.txt"))))
}

// Guards: I1
func TestSigningRefusal(t *testing.T) {
	f := newFixture()
	f.signer.err = errors.New("transit down")
	assertRefusal(t, f.run(t, request()), 503, "signing")

	f = newFixture()
	f.signer.empty = true
	assertRefusal(t, f.run(t, request()), 503, "signing")
}

// Guards: C3
func TestSchemeHeader(t *testing.T) {
	// Envoy routes by exact value, so crawl-signer accepts no other.
	for _, v := range []string{"ftp", "", "HTTP", "https "} {
		f := newFixture()
		assertRefusal(t, f.run(t, request("x-route-scheme", v)), 403, "scheme")
	}
	f := newFixture()
	assertRefusal(t, f.run(t, request(
		"x-route-scheme", "http", "x-route-scheme", "http")), 403, "scheme")

	for _, v := range []string{"http", "https"} {
		f := newFixture()
		mutation(t, f.run(t, request("x-route-scheme", v)))
		if f.robots.calls[0].origin.Scheme != v {
			t.Errorf("%s: robots origin %+v", v, f.robots.calls[0])
		}
	}
}

// Guards: I2
func TestAllowedMutation(t *testing.T) {
	f := newFixture()
	r := f.run(t, request(
		"host", "example.com", "accept", "text/html", "range", "bytes=0-1", "cookie", "a=b",
		"user-agent", "curl/8", "from", "me@example.org", "signature", "forged",
		"x-forwarded-for", "1.2.3.4", "x-crawl-upstream", "http", "content-length", "0",
		"x-forwarded-proto", "http"))
	set, remove := mutation(t, r)
	want := map[string]string{
		"user-agent":      cfg.UserAgent,
		"from":            cfg.From,
		"signature-agent": `"https://bot.example.com"`,
		"signature-input": "sig1=(...)",
		"signature":       "sig1=:example.com:",
	}
	if !maps.Equal(set, want) {
		t.Errorf("set: got %v, want %v", set, want)
	}
	// Which other headers leave is Envoy's route config to decide.
	if len(remove) != 0 {
		t.Errorf("remove: got %v, want none", remove)
	}
	// Clearing it would choose the route again, perhaps differently.
	if r.GetRequestHeaders().GetResponse().GetClearRouteCache() {
		t.Error("route cache cleared")
	}
	if f.robots.calls[0] != (robotsCall{robots.Origin{Scheme: "https", Authority: "example.com"}, "/a"}) {
		t.Errorf("robots: %+v", f.robots.calls)
	}
	m := meta(t, r)
	if m["verdict"].GetStringValue() != "ok" || m["robots"].GetStringValue() != "allowed" ||
		m["keyid"].GetStringValue() != "K" {
		t.Errorf("metadata: %v", m)
	}
}

// Guards: I2
//
// Without a configured From, a caller's From goes: the request must not name
// someone else.
func TestCallerFromRemoved(t *testing.T) {
	f := newFixture()
	c := cfg
	c.From = ""
	f.srv = New(c, f.robots, f.robots, f.signer)
	set, remove := mutation(t, f.run(t, request("from", "me@example.org")))
	if _, ok := set["from"]; ok || !slices.Equal(remove, []string{"from"}) {
		t.Errorf("set %v, remove %v", set, remove)
	}

	f = newFixture()
	f.srv = New(c, f.robots, f.robots, f.signer)
	if _, remove := mutation(t, f.run(t, request())); len(remove) != 0 {
		t.Errorf("remove %v without a From", remove)
	}
}

func TestPlainHTTP(t *testing.T) {
	f := newFixture()
	r := f.run(t, request("x-route-scheme", "http"))
	set, _ := mutation(t, r)
	for name := range set {
		if strings.HasPrefix(name, "x-") {
			t.Errorf("sets %s", name)
		}
	}
	if f.robots.calls[0].origin.Scheme != "http" {
		t.Errorf("robots origin: %+v", f.robots.calls[0])
	}
	// The scheme decides the default port: :80 is fine for http, :443 is not.
	f = newFixture()
	assertRefusal(
		t,
		f.run(t, request("x-route-scheme", "http", ":authority", "example.com:443")),
		403,
		"port",
	)
}

// Guards: I3
func TestAuthorityFromPseudoHeader(t *testing.T) {
	f := newFixture()
	f.run(
		t,
		request(
			":authority",
			"A.Example:443",
			"host",
			"b.example",
			":path",
			"/x%2Fy/../z?q=1",
		),
	)
	want := robotsCall{robots.Origin{Scheme: "https", Authority: "a.example"}, "/x%2Fy/../z?q=1"}
	if len(f.robots.calls) != 1 || f.robots.calls[0] != want {
		t.Errorf("robots: got %+v, want %+v", f.robots.calls, want)
	}
	if !slices.Equal(f.signer.calls, []string{"a.example"}) {
		t.Errorf("signed for %v, want a.example", f.signer.calls)
	}

	// Envoy forwards a trailing dot, so the signature keeps it; robots does not.
	f = newFixture()
	f.run(t, request(":authority", "A.Example.:443"))
	if f.robots.calls[0].origin.Authority != "a.example" ||
		!slices.Equal(f.signer.calls, []string{"a.example."}) {
		t.Errorf("robots %+v, signed for %v", f.robots.calls, f.signer.calls)
	}
}

// Guards: C4
func TestInternalListener(t *testing.T) {
	f := newFixture()
	f.robots.outcome = robots.Disallowed
	r := f.run(t, internalListener(request(":path", "/elsewhere/robots.txt")))
	set, _ := mutation(t, r)
	if len(f.robots.calls) != 0 {
		t.Errorf("robots %v", f.robots.calls)
	}
	if !slices.Equal(f.signer.calls, []string{"example.com"}) || set["signature"] == "" {
		t.Errorf("signer %v, set %v", f.signer.calls, set)
	}
	if m := meta(t, r); m["robots"].GetStringValue() != "skipped" {
		t.Errorf("metadata %v", m)
	}

	// Static rules still apply to the signer's own fetches.
	f = newFixture()
	assertRefusal(
		t,
		f.run(t, internalListener(request(":authority", "127.0.0.1"))),
		403,
		"target",
	)
}

func TestIPv6Literal(t *testing.T) {
	f := newFixture()
	mutation(t, f.run(t, request(":authority", "[2600:AB::1]:443")))
	if f.robots.calls[0].origin.Authority != "[2600:ab::1]" ||
		!slices.Equal(f.signer.calls, []string{"[2600:ab::1]"}) {
		t.Errorf("robots %+v, signed for %v", f.robots.calls, f.signer.calls)
	}
}

func TestEmptyPortRefused(t *testing.T) {
	f := newFixture()
	assertRefusal(t, f.run(t, request(":authority", "example.com:")), 403, "target")
	if len(f.signer.calls)+len(f.robots.calls) != 0 {
		t.Error("an empty port reached robots or the signer")
	}
}

// Guards: C4
func TestOnlyListenerMetadataMakesInternal(t *testing.T) {
	f := newFixture()
	mutation(t, f.run(t, request()))
	if len(f.robots.calls) != 1 {
		t.Error("robots skipped without listener metadata")
	}

	// Only InternalAttribute as the boolean true marks a request internal;
	// the whole listener metadata, as Envoy dumps it to text, doesn't, nor
	// does a source address that looks internal.
	for _, c := range []struct {
		name, attr string
		v          *structpb.Value
	}{
		{"socket source", "source.address", structpb.NewStringValue("/run/envoy/internal.sock")},
		{"internal client source", "source.address", structpb.NewStringValue("envoy://internal_client_address/")},
		{"string true", InternalAttribute, structpb.NewStringValue("true")},
		{"false", InternalAttribute, structpb.NewBoolValue(false)},
		{"metadata dump", "xds.listener_metadata", structpb.NewStringValue(
			`filter_metadata { key: "crawl" value { fields { key: "internal" value { bool_value: true } } } } `,
		)},
	} {
		f := newFixture()
		f.run(t, withAttribute(request(), c.attr, c.v))
		if len(f.robots.calls) != 1 {
			t.Errorf("%s: skipped robots", c.name)
		}
	}
}

// Guards: I5
func TestVerdictCounter(t *testing.T) {
	f := newFixture()
	var got []string
	f.srv.Count = func(v string, took time.Duration) {
		if took <= 0 {
			t.Errorf("%s took %v", v, took)
		}
		got = append(got, v)
	}
	f.run(t, request())
	f.run(t, request(":method", "POST"))
	if !slices.Equal(got, []string{"ok", "method"}) {
		t.Errorf("counted %v", got)
	}
}

func TestOtherPhasesContinue(t *testing.T) {
	f := newFixture()
	s := &fakeStream{
		in: []*extprocv3.ProcessingRequest{{Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{},
		}}},
	}
	if err := f.srv.Process(s); err != nil {
		t.Fatal(err)
	}
	if len(s.out) != 1 || s.out[0].GetResponseHeaders() == nil {
		t.Errorf("got %v", s.out)
	}
}

// skip_robots_txt: no robots.txt, and no Crawl-delay, which comes from it.
func TestSkipRobotsTxt(t *testing.T) {
	f := newFixture()
	c := cfg
	c.SkipRobotsTxt = true
	f.srv = New(c, f.robots, f.robots, f.signer)
	f.robots.outcome, f.robots.wait = robots.Disallowed, time.Minute
	r := f.run(t, request())
	set, _ := mutation(t, r)
	if len(f.robots.calls)+len(f.robots.paced) != 0 || set["signature"] == "" {
		t.Errorf("robots %v, paced %v, set %v", f.robots.calls, f.robots.paced, set)
	}
	if v := meta(t, r)["robots"].GetStringValue(); v != "off" {
		t.Errorf("robots metadata %q", v)
	}
}

func TestAllowInternalTargets(t *testing.T) {
	f := newFixture()
	c := cfg
	c.AllowInternalTargets = true
	f.srv = New(c, f.robots, f.robots, f.signer)
	mutation(t, f.run(t, request(":authority", "10.0.0.1")))

	f = newFixture()
	assertRefusal(t, f.run(t, request(":authority", "10.0.0.1")), 403, "target")
}
