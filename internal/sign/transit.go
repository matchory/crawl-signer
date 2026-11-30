package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
)

const transitTimeout = 2 * time.Second

// Transit signs with an OpenBao or Vault Transit key. The private key stays
// in the server; crawl-signer only sends what it needs signed.
type Transit struct {
	c       *api.Client
	sign    string // the sign path
	keys    string // the key's read path, for its public key
	version int

	// TokenSource, if set, reads the token again after a 403, so a token an
	// agent renewed in place is picked up without a restart. Set it before
	// the first call.
	TokenSource func() (string, error)
}

// maxConns is how many connections to Transit there are at most, in use or
// kept for reuse. A crawl of many hosts signs once per host: when Transit
// slows down, the calls past this many wait for a connection, within their
// timeout, instead of each opening one more to a server already behind.
const maxConns = 64

// NewTransit returns a Transit client. address is unix:///path or an http(s)
// URL; token may be empty when a proxy in front of the server adds it.
func NewTransit(address, mount, key string, version int, token string) (*Transit, error) {
	// The client joins the path unescaped, so a slash would name another path.
	if strings.Contains(key, "/") {
		return nil, errors.New("transit key: the name contains a slash")
	}

	// The token goes to the configured address only: no proxy from the
	// environment, and no redirect, to which Go would copy X-Vault-Token.
	// Go's client and Vault's each follow redirects, so both are told not to.
	// Every call goes to one host, and Go keeps only 2 idle connections per
	// host by default, so a burst of signatures would open and close many.
	c, err := api.NewClient(&api.Config{
		Address: address,
		HttpClient: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConnsPerHost: maxConns,
				MaxConnsPerHost:     maxConns,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		DisableRedirects: true,
		// The Breaker and the Window decide when to call again.
		MaxRetries: 0,
	})
	if err != nil {
		return nil, fmt.Errorf("transit address: %w", err)
	}

	// The client takes a token, a namespace, headers and response wrapping
	// from VAULT_TOKEN, VAULT_NAMESPACE, VAULT_HEADERS and VAULT_WRAP_TTL; the
	// configuration alone decides.
	c.SetToken(token)
	c.SetHeaders(http.Header{api.RequestHeaderName: {"true"}})
	c.SetWrappingLookupFunc(func(string, string) string { return "" })

	prefix := strings.Trim(mount, "/")

	return &Transit{
		c:       c,
		sign:    prefix + "/sign/" + key,
		keys:    prefix + "/keys/" + key,
		version: version,
	}, nil
}

// Sign implements Backend.
func (t *Transit) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	s, err := t.do(ctx, func(ctx context.Context) (*api.Secret, error) {
		return t.c.Logical().WriteWithContext(ctx, t.sign, map[string]any{
			"input":       base64.StdEncoding.EncodeToString(msg),
			"key_version": t.version,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("transit sign: %w", err)
	}

	// "vault:v<N>:<base64>"
	sig, _ := s.Data["signature"].(string)

	parts := strings.SplitN(sig, ":", 3)
	if len(parts) != 3 {
		return nil, errors.New("transit sign: malformed signature")
	}

	return base64.StdEncoding.DecodeString(parts[2])
}

// PublicKey reads the public key of the configured key version, which needs
// read access to the key in addition to sign.
func (t *Transit) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	s, err := t.do(ctx, func(ctx context.Context) (*api.Secret, error) {
		return t.c.Logical().ReadWithContext(ctx, t.keys)
	})
	if err != nil {
		return nil, fmt.Errorf("transit key: %w", err)
	}

	if typ, _ := s.Data["type"].(string); typ != "ed25519" {
		return nil, fmt.Errorf("transit key: type %q, not ed25519", typ)
	}

	keys, _ := s.Data["keys"].(map[string]any)

	k, ok := keys[strconv.Itoa(t.version)].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("transit key: no version %d", t.version)
	}

	encoded, _ := k["public_key"].(string)

	pub, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("transit key: malformed public key")
	}

	return ed25519.PublicKey(pub), nil
}

// do makes one call to Transit within transitTimeout and returns its answer.
func (t *Transit) do(
	ctx context.Context,
	call func(context.Context) (*api.Secret, error),
) (*api.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, transitTimeout)
	defer cancel()

	used := t.c.Token()
	s, err := call(ctx)

	var status *api.ResponseError
	if errors.As(err, &status) && status.StatusCode == http.StatusForbidden &&
		t.TokenSource != nil {
		// A 403 may mean the token expired and was renewed where it is read
		// from: read it again and, if it changed, try once more.
		fresh, rerr := t.TokenSource()
		if fresh = strings.TrimSpace(fresh); rerr == nil && fresh != used {
			t.c.SetToken(fresh)
			s, err = call(ctx)
		}
	}

	switch {
	case errors.As(err, &status):
		// The body is not part of the error: a server can echo the request.
		return nil, fmt.Errorf("status %d", status.StatusCode)
	case err != nil:
		return nil, err
	case s == nil:
		// The client reads a 404, or an answer without a body, as no secret.
		return nil, errors.New("not found, or an empty answer")
	}

	return s, nil
}
