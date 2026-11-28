package extproc

import (
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// cooldownHeader tells the caller to send nothing in the cooldown's scope,
// through any route, before its until.
const cooldownHeader = "egress-cooldown"

const (
	scopeDomain = "domain"
	scopePath   = "path"
	// A cooldown lasts minCooldown plus a uniform random part of up to
	// cooldownJitter, drawn per denial, so cooldowns declared together don't
	// end together.
	minCooldown    = 14 * 24 * time.Hour
	cooldownJitter = 14 * 24 * time.Hour
)

// A cooldown follows a denial of a signed request: by the origin, for its
// whole domain, or by robots.txt, for the disallowed path prefix.
type cooldown struct {
	until time.Time
	scope string
	// domain is the domain the cooldown covers, or for path scope the
	// domain of host.
	domain     string
	host, path string
}

// denied reports whether a response denies the crawler: a status that
// refuses it, or a challenge in place of the page.
func denied(h *extprocv3.HttpHeaders) bool {
	for _, hv := range h.GetHeaders().GetHeaders() {
		value := hv.GetValue()
		if hv.GetRawValue() != nil {
			value = string(hv.GetRawValue())
		}

		switch strings.ToLower(hv.GetKey()) {
		case ":status":
			switch code, _ := strconv.Atoi(value); code {
			case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden,
				http.StatusUnavailableForLegalReasons:
				return true
			}
		case "cf-mitigated":
			if strings.EqualFold(strings.TrimSpace(value), "challenge") {
				return true
			}
		}
	}

	return false
}

func (s *Server) until() time.Time {
	//nolint:gosec // G404: spreads out expiry times; nothing depends on guessing them.
	return s.now().Add(minCooldown + rand.N(cooldownJitter)).UTC()
}

func (s *Server) domainCooldown(host, path string) (cooldown, error) {
	d, err := s.domains.Domain(host, path)
	if err != nil {
		return cooldown{}, err
	}

	return cooldown{until: s.until(), scope: scopeDomain, domain: d}, nil
}

// robotsCooldown scopes a robots.txt denial to the rule's path. A pattern
// with a wildcard or an end anchor is no prefix, so it widens to the domain.
// It reports false when no scope can be named; the refusal stands anyway.
func (s *Server) robotsCooldown(host, path, rule string) (cooldown, bool) {
	if rule == "" || strings.ContainsAny(rule, "*$") {
		c, err := s.domainCooldown(host, path)
		if err != nil {
			log.Printf("no cooldown for robots.txt of %s: %v", host, err)
		}

		return c, err == nil
	}

	d, err := s.domains.Domain(host, path)
	if err != nil {
		d = host
	}

	return cooldown{until: s.until(), scope: scopePath, domain: d, host: host, path: rule}, true
}

// String is the header value: "until=<RFC 3339>; scope=domain; domain=<d>"
// or "until=<RFC 3339>; scope=path; host=<h>; path=<prefix>".
func (c cooldown) String() string {
	v := "until=" + c.until.Format(time.RFC3339) + "; scope=" + c.scope
	if c.scope == scopePath {
		return v + "; host=" + c.host + "; path=" + escape(c.path)
	}

	return v + "; domain=" + escape(c.domain)
}

// record puts the cooldown in the request's metadata, for the access log.
func (c cooldown) record(md map[string]any) {
	md["cooldown_until"] = c.until.Format(time.RFC3339)
	md["cooldown_scope"] = c.scope
	md["cooldown_domain"] = c.domain
	md["cooldown_path"] = c.path
}

// escape percent-encodes what would end a parameter or the header value, so
// a path stays one value; a path is percent-encoded already, so it still
// names the same prefix.
func escape(s string) string {
	var b strings.Builder

	for i := range len(s) {
		if c := s[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`;,"\`, c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}

	return b.String()
}
