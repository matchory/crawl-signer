// Package extproc is the Envoy ext_proc server: one verdict per request, and
// header mutations for the requests it lets through.
package extproc

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/matchory/crawl-signer/internal/config"
	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/rules"
	"github.com/matchory/crawl-signer/internal/sign"
	"github.com/matchory/crawl-signer/internal/whois"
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
	Signals(o robots.Origin) robots.Signals
}

// Pacer spaces requests to an origin by its Crawl-delay, and holds them back
// while it asked for a pause; *robots.Pacer implements it.
type Pacer interface {
	Pace(o robots.Origin) time.Duration
	Hold(o robots.Origin, d time.Duration)
	Held(o robots.Origin) time.Duration
}

// Signer returns the signature headers for an authority; *sign.Signer
// implements it.
type Signer interface {
	Headers(ctx context.Context, authority string) ([]rules.Header, error)
}

// Whois names the caller behind an address; *whois.Resolver implements it.
type Whois interface {
	Lookup(ctx context.Context, a netip.Addr) (whois.Caller, error)
}

// Server is Envoy's external processor: one verdict per request.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer

	cfg    config.Config
	robots Robots
	pacer  Pacer
	signer Signer
	whois  Whois
	now    func() time.Time

	// Count, if set, is called once per request with its verdict.
	Count func(verdict string)
}

// New returns a Server. cfg.SigningKey.KeyID must be the key's resolved
// keyid. w may be nil, which leaves every caller "unknown".
func New(cfg config.Config, r Robots, p Pacer, s Signer, w Whois) *Server {
	return &Server{cfg: cfg, robots: r, pacer: p, signer: s, whois: w, now: time.Now}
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
			resp = s.responseHeaders(origin, r.ResponseHeaders)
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

func (s *Server) requestHeaders(
	ctx context.Context,
	req *extprocv3.ProcessingRequest,
	h *extprocv3.HttpHeaders,
) (*extprocv3.ProcessingResponse, *robots.Origin) {
	md := map[string]any{"keyid": s.cfg.SigningKey.KeyID}

	internal, addr := source(req.GetAttributes())
	s.caller(ctx, md, internal, addr)

	r := parseHeaders(h, s.cfg.SchemeHeader)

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
		AllowInternal: s.cfg.AllowInternalTargets,
	})
	if !v.OK {
		return s.refuse(md, v.Status, v.Reason), nil
	}

	canon := sign.CanonicalAuthority(scheme, r.authority)
	if canon == "" {
		return s.refuse(md, http.StatusForbidden, "target"), nil
	}

	origin := robots.Origin{Scheme: scheme, Authority: canon}
	if reason := s.robotsVerdict(ctx, md, internal, origin, r.path); reason != "" {
		return s.refuse(md, http.StatusForbidden, reason), nil
	}

	sigAuthority := sign.SignatureAuthority(scheme, r.authority)
	if sigAuthority == "" {
		return s.refuse(md, http.StatusForbidden, "target"), nil
	}

	sig, err := s.signer.Headers(ctx, sigAuthority)
	if err != nil || len(sig) == 0 {
		return s.refuse(md, http.StatusServiceUnavailable, "signing"), nil
	}

	if refusal := s.pace(md, internal, origin); refusal != nil {
		return refusal, nil
	}

	md["verdict"] = "ok"
	s.count("ok")

	// The route cache stays: crawl-signer sets no header Envoy routes by,
	// and removes headers, such as the scheme header, that a route chosen
	// again might match.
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

// pace refuses a request to an origin that asked for a pause, or that
// Crawl-delay spaces it from the last one. Last, so only a request that goes
// out takes the origin's slot. Refused, not held: waiting here would queue
// requests in crawl-signer. crawl-signer's own fetches are neither.
func (s *Server) pace(
	md map[string]any,
	internal bool,
	o robots.Origin,
) *extprocv3.ProcessingResponse {
	if internal {
		return nil
	}

	if wait := s.pacer.Held(o); wait > 0 {
		return s.refuse(md, http.StatusTooManyRequests, "retry-after", retryAfter(wait))
	}

	if s.cfg.SkipRobotsTxt {
		return nil
	}

	if wait := s.pacer.Pace(o); wait > 0 {
		return s.refuse(md, http.StatusTooManyRequests, "crawl-delay", retryAfter(wait))
	}

	return nil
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
	o *robots.Origin,
	h *extprocv3.HttpHeaders,
) *extprocv3.ProcessingResponse {
	if o != nil {
		if d, ok := pause(h, s.now()); ok {
			s.pacer.Hold(*o, d)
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

	if secs, err := strconv.ParseInt(after, 10, 64); err == nil {
		return time.Duration(min(secs, int64(math.MaxInt64/time.Second))) * time.Second, secs > 0
	}

	if t, err := http.ParseTime(after); err == nil && t.After(now) {
		return t.Sub(now), true
	}

	return 0, false
}

// caller names the caller in md: "internal" for crawl-signer's own fetches,
// the tailnet node when whois knows it, "unknown" otherwise.
func (s *Server) caller(ctx context.Context, md map[string]any, internal bool, addr netip.Addr) {
	md["caller"], md["caller_tags"] = "unknown", []any{}

	switch {
	case internal:
		md["caller"] = "internal"
	case addr.IsValid() && s.whois != nil:
		c, err := s.whois.Lookup(ctx, addr)
		if err != nil {
			return
		}

		tags := make([]any, len(c.Tags))
		for i, t := range c.Tags {
			tags[i] = t
		}

		md["caller"], md["caller_tags"] = c.Node, tags
	}
}

// robotsVerdict records robots.txt's outcome in md, and the rule that
// disallows the path, and returns the refusal reason, or "" if the request
// may go ahead.
func (s *Server) robotsVerdict(
	ctx context.Context,
	md map[string]any,
	internal bool,
	o robots.Origin,
	path string,
) string {
	if internal {
		// crawl-signer's own robots.txt fetches, redirects included: checking
		// robots.txt here would wait on the very fetch that is in flight.
		md["robots"] = "skipped"

		return ""
	}

	if s.cfg.SkipRobotsTxt {
		md["robots"] = "off"

		return ""
	}

	outcome, rule := s.robots.Check(ctx, o, path)
	md["robots"] = outcome.String()
	recordSignals(md, s.robots.Signals(o))

	switch outcome {
	case robots.Allowed:
		return ""
	case robots.Disallowed:
		md["robots_rule"] = rule

		return "robots"
	default:
		return "robots-unavailable"
	}
}

// recordSignals puts the origin's content-usage lines in md, for the access
// log: information for the caller, which crawl-signer doesn't act on.
func recordSignals(md map[string]any, sig robots.Signals) {
	for key, lines := range map[string][]string{
		"content_signal": sig.ContentSignal,
		"content_usage":  sig.ContentUsage,
	} {
		if len(lines) == 0 {
			continue
		}

		list := make([]any, len(lines))
		for i, l := range lines {
			list[i] = l
		}

		md[key] = list
	}
}

// mutation sets the identity Web Bot Auth asks for: User-Agent, From and the
// signature. It leaves every other header alone; which headers a caller may
// send is Envoy's route config to decide. A caller's From goes when none is
// configured, so the request never names someone else.
func (s *Server) mutation(sig, headers []rules.Header) *extprocv3.HeaderMutation {
	set := []rules.Header{{Name: "user-agent", Value: s.cfg.UserAgent}}
	if s.cfg.From != "" {
		set = append(set, rules.Header{Name: fromHeader, Value: s.cfg.From})
	}

	set = append(set, sig...)

	mut := &extprocv3.HeaderMutation{}
	for _, x := range set {
		mut.SetHeaders = append(mut.SetHeaders, header(strings.ToLower(x.Name), x.Value))
	}

	if s.cfg.From == "" &&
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

// source reports whether the request came in on Envoy's internal listener,
// and the caller address for whois. Anything but InternalAttribute as the
// boolean true, including a missing one, is a normal caller, so robots.txt
// can only be skipped by Envoy's own config.
func source(attrs map[string]*structpb.Struct) (bool, netip.Addr) {
	var (
		internal bool
		addr     netip.Addr
	)

	for _, st := range attrs {
		f := st.GetFields()
		if v, ok := f[InternalAttribute].GetKind().(*structpb.Value_BoolValue); ok && v.BoolValue {
			internal = true
		}
		if s := f["source.address"].GetStringValue(); s != "" {
			if ap, err := netip.ParseAddrPort(s); err == nil {
				addr = ap.Addr().Unmap()
			} else if a, err := netip.ParseAddr(s); err == nil {
				addr = a.Unmap()
			}
		}
	}
	return internal, addr
}

func (s *Server) refuse(
	md map[string]any,
	status int,
	reason string,
	extra ...*corev3.HeaderValueOption,
) *extprocv3.ProcessingResponse {
	md["verdict"] = reason
	s.count(reason)
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				//nolint:gosec // G115: status is one of net/http's constants.
				Status: &typev3.HttpStatus{Code: typev3.StatusCode(status)},
				Headers: &extprocv3.HeaderMutation{
					SetHeaders: append(
						[]*corev3.HeaderValueOption{header(s.cfg.RefusalHeader, reason)},
						extra...,
					),
				},
				Details: "crawl_gateway_" + reason,
			},
		},
		DynamicMetadata: metadata(md),
	}
}

func (s *Server) count(verdict string) {
	if s.Count != nil {
		s.Count(verdict)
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
