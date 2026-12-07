// Package sign produces Web Bot Auth (RFC 9421) signature headers with an
// Ed25519 key, held in memory or in OpenBao or Vault Transit.
package sign

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/matchory/crawl-signer/internal/authority"
)

// Agent is the Signature-Agent: the URL of the key directory, and the form
// the header takes.
type Agent struct {
	URL string
	// Dictionary sends the dictionary form of the later Web Bot Auth
	// drafts, sig1="<URL>", covered as "signature-agent";key="sig1".
	// Without it, the header is the structured string "<URL>" of
	// draft-meunier-http-message-signatures-directory-03, which is what
	// Cloudflare verifies: it fails the dictionary form.
	Dictionary bool
	// ByHost says whether a host and its subdomains get the dictionary
	// form, in place of Dictionary. Its keys are canonical hostnames.
	ByHost map[string]bool
}

// For returns the Agent as a request to sigAuthority sends it: in the form
// ByHost gives the longest of the host and its parent domains, or else in
// the form of Dictionary.
func (a Agent) For(sigAuthority string) Agent {
	out := Agent{URL: a.URL, Dictionary: a.Dictionary}

	host := authority.Canonical("", sigAuthority)
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}

	// An address has no parent domains: 2.1 is none of 192.0.2.1.
	_, err := netip.ParseAddr(host)
	literal := err == nil

	for {
		if d, ok := a.ByHost[host]; ok {
			out.Dictionary = d

			return out
		}

		_, parent, ok := strings.Cut(host, ".")
		if !ok || literal {
			return out
		}

		host = parent
	}
}

// Header returns the Signature-Agent header value.
func (a Agent) Header() string {
	if a.Dictionary {
		return `sig1="` + a.URL + `"`
	}

	return `"` + a.URL + `"`
}

func (a Agent) component() string {
	if a.Dictionary {
		return `"signature-agent";key="sig1"`
	}

	return `"signature-agent"`
}

// Request is what a signature can cover of a request, as Envoy forwards it.
type Request struct {
	// Method is the method, GET or HEAD.
	Method string
	// Scheme is the scheme of the fetch, http or https.
	Scheme string
	// Authority is the @authority value: authority.Signature of :authority.
	Authority string
	// Received is :authority as Envoy forwards it, which a verifier
	// rebuilds @target-uri from.
	Received string
	// Path is :path, with its query.
	Path string
}

// Order lists the components a Cover can add, in the order a signature
// covers them, between @authority and signature-agent.
var Order = []string{"@method", "@path", "@query", "@target-uri"}

// Cover is what a signature covers beyond @authority and signature-agent:
// components from Order, and a nonce.
type Cover struct {
	Components []string
	Nonce      bool
}

// narrow reports whether c adds nothing, so one signature serves every
// request to an authority.
func (c Cover) narrow() bool { return len(c.Components) == 0 && !c.Nonce }

// Base returns the RFC 9421 signature base of a Web Bot Auth request
// signature covering components from Order, and the Signature-Input value.
// nonce is left out when empty.
func Base(
	r Request,
	agent Agent,
	components []string,
	keyid, nonce string,
	created, expires int64,
) (string, string) {
	covered := []Component{{ID: `"@authority"`, Value: r.Authority}}
	for _, id := range Order {
		if slices.Contains(components, id) {
			covered = append(covered, Component{ID: strconv.Quote(id), Value: r.value(id)})
		}
	}
	covered = append(covered, Component{ID: agent.component(), Value: strconv.Quote(agent.URL)})

	base, params := Params{
		Components: covered,
		Created:    created,
		Expires:    expires,
		Nonce:      nonce,
		KeyID:      keyid,
		Tag:        "web-bot-auth",
	}.Base()

	return base, "sig1=" + params
}

// Valid reports whether every value of r that can become a line of the
// signature base is visible ASCII: another byte would end the line, or fail
// to match what Envoy sends.
func (r Request) Valid() bool {
	return authority.Visible(r.Method) && authority.Visible(r.Scheme) &&
		authority.Visible(r.Authority) && authority.Visible(r.Received) && authority.Visible(r.Path)
}

// value is the RFC 9421 value of derived component id (section 2.2).
func (r Request) value(id string) string {
	path, query, _ := strings.Cut(r.Path, "?")
	if path == "" {
		path = "/"
	}

	switch id {
	case "@method":
		return r.Method
	case "@path":
		return path
	case "@query":
		return "?" + query
	default: // @target-uri
		return r.Scheme + "://" + r.Received + r.Path
	}
}

// Component is a component a signature covers: its identifier as the
// signature base writes it, such as "@authority";req, and its value.
type Component struct {
	ID, Value string
}

// Params are an Ed25519 signature's covered components, in order, and its
// parameters. An empty Nonce is left out.
type Params struct {
	Components       []Component
	Created, Expires int64
	Nonce            string
	KeyID, Tag       string
}

// Base returns the RFC 9421 signature base, and the signature parameters
// that follow the label in Signature-Input.
func (p Params) Base() (string, string) {
	ids := make([]string, len(p.Components))

	var b strings.Builder
	for i, c := range p.Components {
		ids[i] = c.ID
		b.WriteString(c.ID + ": " + c.Value + "\n")
	}

	nonce := ""
	if p.Nonce != "" {
		nonce = fmt.Sprintf(";nonce=%q", p.Nonce)
	}

	params := fmt.Sprintf(
		`(%s);created=%d;expires=%d%s;keyid=%q;alg="ed25519";tag=%q`,
		strings.Join(ids, " "),
		p.Created,
		p.Expires,
		nonce,
		p.KeyID,
		p.Tag,
	)
	b.WriteString(`"@signature-params": ` + params)

	return b.String(), params
}
