// Package sign produces Web Bot Auth (RFC 9421) signature headers with an
// Ed25519 key, held in memory or in OpenBao or Vault Transit.
package sign

import (
	"fmt"
	"strconv"
	"strings"
)

// Agent is the Signature-Agent: the URL of the key directory. The header is
// the structured string "<URL>" of
// draft-meunier-http-message-signatures-directory-03, which is what
// Cloudflare verifies; it fails the dictionary form of later drafts.
type Agent struct {
	URL string
}

// Header returns the Signature-Agent header value.
func (a Agent) Header() string {
	return `"` + a.URL + `"`
}

func (a Agent) component() string {
	return `"signature-agent"`
}

// Base returns the RFC 9421 signature base of a Web Bot Auth request
// signature and the Signature-Input value.
func Base(authority string, agent Agent, keyid string, created, expires int64) (string, string) {
	base, params := Params{
		Components: []Component{
			{ID: `"@authority"`, Value: authority},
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
