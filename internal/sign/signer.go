package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"github.com/matchory/crawl-signer/internal/authority"
	"github.com/matchory/crawl-signer/internal/rules"
)

const (
	step     = 30 // created is aligned to this many seconds
	validity = 60 // seconds a signature stays valid
	refresh  = 10 // re-sign this many seconds before expiry
	early    = 10 // and in the background from this many seconds before that
)

// Backend signs a message with the Ed25519 key.
type Backend interface {
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

// Verified returns b with every signature checked against pub, the public
// key the keyid names. A remote backend that signs with another key, through
// a misconfigured proxy or a rotated key version, then fails closed instead
// of sending signatures no verifier accepts.
func Verified(b Backend, pub ed25519.PublicKey) Backend { return verified{b, pub} }

type verified struct {
	Backend

	pub ed25519.PublicKey
}

func (v verified) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	sig, err := v.Backend.Sign(ctx, msg)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(v.pub, msg, sig) {
		return nil, errors.New("sign: the signature doesn't verify with the key read at startup")
	}
	return sig, nil
}

// Signer caches one signature per authority; a signature is valid for 60 s.
type Signer struct {
	b     Backend
	agent Agent
	keyid string
	now   func() time.Time
	w     *Window[[]rules.Header]
}

// NewSigner returns a Signer that signs with b as the Signature-Agent agent,
// naming the key keyid.
func NewSigner(b Backend, agent Agent, keyid string, now func() time.Time) *Signer {
	return &Signer{
		b:     b,
		agent: agent,
		keyid: keyid,
		now:   now,
		w:     NewWindow[[]rules.Header](refresh, early),
	}
}

// Headers returns Signature-Agent, Signature-Input and Signature for the
// canonical authority. If re-signing fails, a still-unexpired entry is served.
func (s *Signer) Headers(ctx context.Context, sigAuthority string) ([]rules.Header, error) {
	if authority.Canonical("", sigAuthority) == "" {
		return nil, errors.New("sign: invalid authority")
	}
	now := s.now().Unix()

	h, err := s.w.Get(sigAuthority, now, func() ([]rules.Header, int64, error) {
		created := now - now%step
		expires := created + validity
		agent := s.agent.For(sigAuthority)
		base, input := Base(sigAuthority, agent, s.keyid, created, expires)
		sig, err := s.b.Sign(context.WithoutCancel(ctx), []byte(base))
		if err != nil {
			return nil, 0, err
		}
		return []rules.Header{
			{Name: "Signature-Agent", Value: agent.Header()},
			{Name: "Signature-Input", Value: input},
			{Name: "Signature", Value: "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":"},
		}, expires, nil
	})
	if err != nil {
		return nil, err
	}

	return clone(h), nil
}

func clone(h []rules.Header) []rules.Header { return append([]rules.Header(nil), h...) }
