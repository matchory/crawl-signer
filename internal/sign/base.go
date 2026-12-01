// Package sign produces Web Bot Auth (RFC 9421) signature headers with an
// Ed25519 key, held in memory or in OpenBao or Vault Transit.
package sign

import (
	"fmt"
	"net/netip"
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

// Base returns the RFC 9421 signature base of a Web Bot Auth request
// signature and the Signature-Input value.
func Base(sigAuthority string, agent Agent, keyid string, created, expires int64) (string, string) {
	base, params := Params{
		Components: []Component{
			{ID: `"@authority"`, Value: sigAuthority},
			{ID: agent.component(), Value: strconv.Quote(agent.URL)},
		},
		Created: created,
		Expires: expires,
		KeyID:   keyid,
		Tag:     "web-bot-auth",
	}.Base()

	return base, "sig1=" + params
}

// Component is a component a signature covers: its identifier as the
// signature base writes it, such as "@authority";req, and its value.
type Component struct {
	ID, Value string
}

// Params are an Ed25519 signature's covered components, in order, and its
// parameters.
type Params struct {
	Components       []Component
	Created, Expires int64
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

	params := fmt.Sprintf(
		`(%s);created=%d;expires=%d;keyid=%q;alg="ed25519";tag=%q`,
		strings.Join(ids, " "),
		p.Created,
		p.Expires,
		p.KeyID,
		p.Tag,
	)
	b.WriteString(`"@signature-params": ` + params)

	return b.String(), params
}
