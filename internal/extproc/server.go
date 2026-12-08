// Package extproc is the Envoy ext_proc server: one verdict per request, and
// header mutations for the requests it lets through.
package extproc

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/matchory/crawl-signer/internal/authority"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/rules"
	"github.com/matchory/crawl-signer/internal/sign"
)

const (
	namespace   = "crawl"
	fromHeader  = "from"
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// Robots decides whether robots.txt lets the crawler fetch a path, and names
// the rule that disallows it; *robots.Cache implements it.
type Robots interface {
	Check(ctx context.Context, o robots.Origin, path string) (robots.Outcome, string)
}

// Pacer spaces requests to an origin by its Crawl-delay, and holds them back
// while it asked for a pause; Local adapts *robots.Pacer to it. A pacer that
// keeps its state elsewhere can fail: a request it can't decide on is refused,
// and the pacer, not the Server, logs and counts its failures, as a signing
// backend does.
type Pacer interface {
	Pace(ctx context.Context, o robots.Origin) (time.Duration, error)
	Hold(ctx context.Context, o robots.Origin, d time.Duration) error
	Held(ctx context.Context, o robots.Origin) (time.Duration, error)
}

// Local is a Pacer that keeps its state in this process, and never fails.
func Local(p *robots.Pacer) Pacer { return local{p} }

type local struct{ p *robots.Pacer }

func (l local) Pace(_ context.Context, o robots.Origin) (time.Duration, error) {
	return l.p.Pace(o), nil
}

func (l local) Hold(_ context.Context, o robots.Origin, d time.Duration) error {
	l.p.Hold(o, d)
	return nil
}

func (l local) Held(_ context.Context, o robots.Origin) (time.Duration, error) {
	return l.p.Held(o), nil
}

// Signer returns the signature headers for a request; *sign.Signer
// implements it.
type Signer interface {
	Headers(ctx context.Context, r sign.Request) ([]rules.Header, error)
}

// Server is Envoy's external processor: one verdict per request.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer

	opts   Options
	robots Robots
	pacer  Pacer
	signer Signer
	now    func() time.Time

	// Count, if set, is called once per request with its verdict and how
	// long crawl-signer took to reach it.
	Count func(verdict string, took time.Duration)
}

// Options is what the Server needs from the configuration.
type Options struct {
	// KeyID is the signing key's keyid, for the metadata.
	KeyID         string
	UserAgent     string
	From          string
	SchemeHeader  string
	RefusalHeader string
	// SkipRobotsTxt turns off robots.txt and Crawl-delay.
	SkipRobotsTxt bool
	// AllowInternalTargets lets through literal internal addresses.
	AllowInternalTargets bool
}

// New returns a Server.
func New(opts Options, r Robots, p Pacer, s Signer) *Server {
	return &Server{opts: opts, robots: r, pacer: p, signer: s, now: time.Now}
}

// Process answers the messages of one ext_proc stream, which carries one
// HTTP request.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	// The origin of the request once it is let through: its response can
	// hold it back.
	var origin *robots.Origin

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var resp *extprocv3.ProcessingResponse
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			resp, origin = s.requestHeaders(stream.Context(), req, r.RequestHeaders)
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			resp = s.responseHeaders(stream.Context(), origin, r.ResponseHeaders)
		case *extprocv3.ProcessingRequest_RequestBody:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestBody{
					RequestBody: &extprocv3.BodyResponse{},
				},
			}
		case *extprocv3.ProcessingRequest_ResponseBody:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseBody{
					ResponseBody: &extprocv3.BodyResponse{},
				},
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestTrailers{
					RequestTrailers: &extprocv3.TrailersResponse{},
				},
			}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			resp = &extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseTrailers{
					ResponseTrailers: &extprocv3.TrailersResponse{},
				},
			}
		default:
			continue
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// incoming is what crawl-signer reads from the request headers Envoy sends.
type incoming struct {
	method, authority, path string
	schemes                 []string
	// headers are the regular headers, without pseudo-headers, with
	// lowercase names.
	headers []rules.Header
}

// upstreamScheme reads the scheme header's values. Callers send
// absolute-form http:// URLs; Envoy routes by the scheme header, so
// crawl-signer accepts only the exact values a route can match, and https
// without one.
func upstreamScheme(values []string) (string, bool) {
	switch {
	case len(values) == 0:
		return schemeHTTPS, true
	case len(values) == 1 && (values[0] == schemeHTTP || values[0] == schemeHTTPS):
		return values[0], true
	}

	return "", false
}

func parseHeaders(h *extprocv3.HttpHeaders, schemeHeader string) incoming {
	var r incoming

	for _, hv := range h.GetHeaders().GetHeaders() {
		name := strings.ToLower(hv.GetKey())

		value := hv.GetValue()
		if hv.GetRawValue() != nil {
			value = string(hv.GetRawValue())
		}

		switch name {
		case ":method":
			r.method = value
		case ":authority":
			r.authority = value
		case ":path":
			r.path = value
		case schemeHeader:
			r.schemes = append(r.schemes, value)
		}

		if !strings.HasPrefix(name, ":") {
			r.headers = append(r.headers, rules.Header{Name: name, Value: value})
		}
	}

	return r
}

// requestHeaders decides on a request and reports the verdict and how long
// the decision took.
func (s *Server) requestHeaders(
	ctx context.Context,
	req *extprocv3.ProcessingRequest,
	h *extprocv3.HttpHeaders,
) (*extprocv3.ProcessingResponse, *robots.Origin) {
	start := time.Now()
	md := map[string]any{"keyid": s.opts.KeyID}
	resp, origin := s.decide(ctx, req, h, md)
	if s.Count != nil {
		verdict, _ := md["verdict"].(string)
		s.Count(verdict, time.Since(start))
	}
	return resp, origin
}

func (s *Server) decide(
	ctx context.Context,
	req *extprocv3.ProcessingRequest,
	h *extprocv3.HttpHeaders,
	md map[string]any,
) (*extprocv3.ProcessingResponse, *robots.Origin) {
	internal := onInternalListener(req.GetAttributes())

	r := parseHeaders(h, s.opts.SchemeHeader)

	scheme, ok := upstreamScheme(r.schemes)
	if !ok {
		return s.refuse(md, http.StatusForbidden, "scheme"), nil
	}

	v := rules.Check(rules.Request{
		Method:        r.method,
		Scheme:        scheme,
		Authority:     r.authority,
		Path:          r.path,
		Headers:       r.headers,
		Body:          !h.GetEndOfStream(),
		AllowInternal: s.opts.AllowInternalTargets,
	})
	if !v.OK {
		return s.refuse(md, v.Status, v.Reason), nil
	}

	canon := authority.Canonical(scheme, r.authority)
	if canon == "" {
		return s.refuse(md, http.StatusForbidden, "target"), nil
	}

	origin := robots.Origin{Scheme: scheme, Authority: canon}

	// Before robots.txt: an origin that asked for a pause gets no request
	// for a caller, not even the fetch of an expired robots.txt.
	if !internal {
		wait, err := s.pacer.Held(ctx, origin)
		if err != nil {
			return s.refusePacing(md), nil
		}
		if wait > 0 {
			return s.refuse(md, http.StatusTooManyRequests, "retry-after", retryAfter(wait)), nil
		}
	}

	if status, reason := s.robotsVerdict(ctx, md, internal, origin, r.path); reason != "" {
		return s.refuse(md, status, reason), nil
	}

	sigAuthority := authority.Signature(scheme, r.authority)
	if sigAuthority == "" {
		return s.refuse(md, http.StatusForbidden, "target"), nil
	}

	sr := sign.Request{
		Method:    r.method,
		Scheme:    scheme,
		Authority: sigAuthority,
		Received:  r.authority,
		Path:      r.path,
	}
	if !sr.Valid() {
		return s.refuse(md, http.StatusForbidden, "target"), nil
	}

	sig, err := s.signer.Headers(ctx, sr)
	if err != nil || len(sig) == 0 {
		return s.refuse(md, http.StatusServiceUnavailable, "signing"), nil
	}

	if refusal := s.pace(ctx, md, internal, origin); refusal != nil {
		return refusal, nil
	}

	md["verdict"] = "ok"

	// The route cache stays: crawl-signer changes no header Envoy routes by,
	// and the route Envoy chose by the scheme header is the one it checked.
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					Status:         extprocv3.CommonResponse_CONTINUE,
					HeaderMutation: s.mutation(sig, r.headers),
				},
			},
		},
		DynamicMetadata: metadata(md),
	}, &origin
}

// pace refuses a request that Crawl-delay spaces from the last one to its
// origin. Last, so only a request that goes out takes the origin's slot.
// Refused, not held: waiting here would queue requests in crawl-signer.
// crawl-signer's own fetches aren't paced.
func (s *Server) pace(
	ctx context.Context,
	md map[string]any,
	internal bool,
	o robots.Origin,
) *extprocv3.ProcessingResponse {
	if internal || s.opts.SkipRobotsTxt {
		return nil
	}

	wait, err := s.pacer.Pace(ctx, o)
	if err != nil {
		return s.refusePacing(md)
	}
	if wait > 0 {
		return s.refuse(md, http.StatusTooManyRequests, "crawl-delay", retryAfter(wait))
	}

	return nil
}

// refusePacing refuses a request the pacer couldn't decide on: it may be
// held, or too soon, and crawl-signer fails closed.
func (s *Server) refusePacing(md map[string]any) *extprocv3.ProcessingResponse {
	return s.refuse(md, http.StatusServiceUnavailable, "pacing", retryAfter(time.Second))
}

// retryAfter is the Retry-After header for wait, in seconds rounded up.
func retryAfter(wait time.Duration) *corev3.HeaderValueOption {
	secs := int64((wait + time.Second - 1) / time.Second)

	return header("retry-after", strconv.FormatInt(secs, 10))
}

// responseHeaders holds the origin back when it answers 429 or 503 with
// Retry-After. It never changes or refuses the response: the origin has
// answered.
func (s *Server) responseHeaders(
	ctx context.Context,
	o *robots.Origin,
	h *extprocv3.HttpHeaders,
) *extprocv3.ProcessingResponse {
	if o != nil {
		if d, ok := pause(h, s.now()); ok {
			// A hold that failed can't refuse a response that has come; the
			// pacer reports it.
			_ = s.pacer.Hold(ctx, *o, d)
		}
	}

	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extprocv3.HeadersResponse{},
		},
	}
}

// pause reads the pause a 429 or 503 asks for: Retry-After in seconds, or as
// an HTTP date.
func pause(h *extprocv3.HttpHeaders, now time.Time) (time.Duration, bool) {
	var status, after string

	for _, hv := range h.GetHeaders().GetHeaders() {
		value := hv.GetValue()
		if hv.GetRawValue() != nil {
			value = string(hv.GetRawValue())
		}

		switch strings.ToLower(hv.GetKey()) {
		case ":status":
			status = value
		case "retry-after":
			after = strings.TrimSpace(value)
		}
	}

	if status != "429" && status != "503" || after == "" {
		return 0, false
	}

	// RFC 9110 10.2.3: delay-seconds is 1*DIGIT, so no sign; a value too
	// large to parse is as long as can be, and the hold's cap applies.
	if strings.Trim(after, "0123456789") == "" {
		secs, err := strconv.ParseInt(after, 10, 64)
		if err != nil {
			secs = math.MaxInt64
		}
		return time.Duration(min(secs, int64(math.MaxInt64/time.Second))) * time.Second, secs > 0
	}

	if t, err := http.ParseTime(after); err == nil && t.After(now) {
		return t.Sub(now), true
	}

	return 0, false
}

// robotsVerdict records robots.txt's outcome in md, and the rule that
// disallows the path, and returns the refusal's status and reason, or "" if
// the request may go ahead. A disallowed path stays refused, so it is a 403;
// a robots.txt that can't be read may be readable later, so it is a 503.
func (s *Server) robotsVerdict(
	ctx context.Context,
	md map[string]any,
	internal bool,
	o robots.Origin,
	path string,
) (int, string) {
	if internal {
		// crawl-signer's own robots.txt fetches, redirects included: checking
		// robots.txt here would wait on the very fetch that is in flight.
		md["robots"] = "skipped"

		return 0, ""
	}

	if s.opts.SkipRobotsTxt {
		md["robots"] = "off"

		return 0, ""
	}

	outcome, rule := s.robots.Check(ctx, o, path)
	md["robots"] = outcome.String()

	switch outcome {
	case robots.Allowed:
		return 0, ""
	case robots.Disallowed:
		md["robots_rule"] = rule

		return http.StatusForbidden, "robots"
	default:
		return http.StatusServiceUnavailable, "robots-unavailable"
	}
}

// mutation sets the identity Web Bot Auth asks for: User-Agent, From and the
// signature. It leaves every other header alone; which headers a caller may
// send is Envoy's route config to decide. A caller's From goes when none is
// configured, so the request never names someone else.
func (s *Server) mutation(sig, headers []rules.Header) *extprocv3.HeaderMutation {
	set := []rules.Header{{Name: "user-agent", Value: s.opts.UserAgent}}
	if s.opts.From != "" {
		set = append(set, rules.Header{Name: fromHeader, Value: s.opts.From})
	}

	set = append(set, sig...)

	mut := &extprocv3.HeaderMutation{}
	for _, x := range set {
		mut.SetHeaders = append(mut.SetHeaders, header(strings.ToLower(x.Name), x.Value))
	}

	if s.opts.From == "" &&
		slices.ContainsFunc(headers, func(h rules.Header) bool { return h.Name == fromHeader }) {
		mut.RemoveHeaders = []string{fromHeader}
	}

	return mut
}

// InternalAttribute is the request attribute Envoy must send for the
// internal listener's metadata crawl.internal. Envoy sends a message such as
// xds.listener_metadata only as a text dump, so crawl-signer asks for the
// bool itself; on a listener without the metadata Envoy leaves it out.
const InternalAttribute = `xds.listener_metadata.filter_metadata["crawl"]["internal"]`

// onInternalListener reports whether the request came in on Envoy's internal
// listener. Anything but InternalAttribute as the boolean true, including a
// missing one, is a normal caller, so robots.txt can only be skipped by
// Envoy's own config.
func onInternalListener(attrs map[string]*structpb.Struct) bool {
	for _, st := range attrs {
		if v, ok := st.GetFields()[InternalAttribute].GetKind().(*structpb.Value_BoolValue); ok &&
			v.BoolValue {
			return true
		}
	}
	return false
}

func (s *Server) refuse(
	md map[string]any,
	status int,
	reason string,
	extra ...*corev3.HeaderValueOption,
) *extprocv3.ProcessingResponse {
	md["verdict"] = reason
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				//nolint:gosec // G115: status is one of net/http's constants.
				Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)},
				Headers: &extprocv3.HeaderMutation{
					SetHeaders: append(
						[]*corev3.HeaderValueOption{header(s.opts.RefusalHeader, reason)},
						extra...,
					),
				},
				Details: "crawl_gateway_" + reason,
			},
		},
		DynamicMetadata: metadata(md),
	}
}

func header(name, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: name, RawValue: []byte(value)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func metadata(md map[string]any) *structpb.Struct {
	ns, err := structpb.NewStruct(md)
	if err != nil {
		panic(err) // only strings, ints and string lists go in
	}
	return &structpb.Struct{
		Fields: map[string]*structpb.Value{namespace: structpb.NewStructValue(ns)},
	}
}
