package extproc

import (
	"errors"
	"math"
	"net/http"
	"slices"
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

// exchange runs a stream of these messages and returns the last answer,
// which must leave the response as it is.
func (f *fixture) exchange(t *testing.T, msgs ...*extprocv3.ProcessingRequest) {
	t.Helper()
	s := &fakeStream{in: msgs}
	if err := f.srv.Process(s); err != nil {
		t.Fatalf("Process: %v", err)
	}
	last := s.out[len(s.out)-1].GetResponseHeaders()
	if last == nil || last.GetResponse() != nil {
		t.Fatalf("the response was changed: %v", s.out[len(s.out)-1])
	}
}

var now = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func TestRetryAfterHolds(t *testing.T) {
	example := robots.Origin{Scheme: "https", Authority: "example.com"}
	for _, c := range []struct {
		name     string
		internal bool
		headers  []string
		want     []hold
	}{
		{"429, seconds", false, []string{":status", "429", "retry-after", "120"}, []hold{{example, 2 * time.Minute}}},
		{"503, date", false, []string{":status", "503", "Retry-After", now.Add(time.Hour).Format(http.TimeFormat)}, []hold{{example, time.Hour}}},
		// robots.txt answered 429: the origin asked crawl-signer as well.
		{"internal fetch", true, []string{":status", "429", "retry-after", "30"}, []hold{{example, 30 * time.Second}}},
		{"200", false, []string{":status", "200", "retry-after", "120"}, nil},
		{"429 without", false, []string{":status", "429"}, nil},
		{"zero", false, []string{":status", "429", "retry-after", "0"}, nil},
		{"past date", false, []string{":status", "503", "retry-after", now.Add(-time.Hour).Format(http.TimeFormat)}, nil},
		{"garbage", false, []string{":status", "503", "retry-after", "soon"}, nil},
		// RFC 9110: digits only; a value too large to parse is the longest.
		{"signed", false, []string{":status", "429", "retry-after", "+30"}, nil},
		{"negative", false, []string{":status", "429", "retry-after", "-30"}, nil},
		{"huge", false, []string{":status", "429", "retry-after", "99999999999999999999"}, []hold{{example, time.Duration(math.MaxInt64/int64(time.Second)) * time.Second}}},
	} {
		f := newFixture()
		f.srv.now = func() time.Time { return now }
		req := request()
		if c.internal {
			req = internalListener(request())
		}
		f.exchange(t, req, response(c.headers...))
		if !slices.Equal(f.robots.holds, c.want) {
			t.Errorf("%s: holds %v, want %v", c.name, f.robots.holds, c.want)
		}
	}

	// Only a request that went out can hold its origin.
	f := newFixture()
	f.robots.outcome = robots.Disallowed
	f.exchange(t, request(), response(":status", "429", "retry-after", "120"))
	f.exchange(t, response(":status", "429", "retry-after", "120"))
	if len(f.robots.holds) != 0 {
		t.Errorf("holds %v without a request let through", f.robots.holds)
	}
}

// A hold the pacer fails to record leaves the response as it is: the origin
// has answered.
func TestRetryAfterHoldFails(t *testing.T) {
	f := newFixture()
	f.robots.holdErr = errors.New("store down")
	f.exchange(t, request(), response(":status", "429", "retry-after", "120"))
	if len(f.robots.holds) != 1 {
		t.Errorf("holds %v, want the one tried", f.robots.holds)
	}
}

func TestRetryAfterRefusal(t *testing.T) {
	f := newFixture()
	f.robots.held = 90*time.Second + time.Millisecond
	r := f.run(t, request())
	assertRefusal(t, r, 429, "retry-after")
	var got string
	for _, h := range r.GetImmediateResponse().GetHeaders().GetSetHeaders() {
		if h.GetHeader().GetKey() == "retry-after" {
			got = string(h.GetHeader().GetRawValue())
		}
	}
	if got != "91" || len(f.robots.paced) != 0 {
		t.Errorf("retry-after %q, paced %v", got, f.robots.paced)
	}
	// Refused before robots.txt and the key: neither a fetch of an expired
	// robots.txt nor a signature is spent on an origin that asked for a pause.
	if len(f.robots.calls)+len(f.signer.calls) != 0 {
		t.Errorf("a held request reached robots.txt or the signer")
	}

	// With robots.txt off, the pause still holds.
	f = newFixture()
	c := cfg
	c.SkipRobotsTxt = true
	f.srv = New(c, f.robots, f.robots, f.signer)
	f.robots.held = time.Minute
	assertRefusal(t, f.run(t, request()), 429, "retry-after")

	// crawl-signer's own fetches aren't held.
	f = newFixture()
	f.robots.held = time.Minute
	mutation(t, f.run(t, internalListener(request(":path", "/robots.txt"))))
}
