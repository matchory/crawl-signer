package sign

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
)

const (
	transitTimeout = 2 * time.Second
	maxResponse    = 64 << 10
)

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
	// The client joins the path unescaped and resolves its dot segments, so
	// a slash, "." or ".." would name another path.
	prefix := strings.Trim(mount, "/")
	if p := "/" + prefix + "/sign/" + key; strings.Contains(key, "/") || path.Clean(p) != p {
		return nil, errors.New("transit: the mount or the key's name doesn't name one path")
	}

	// The token goes to the configured address only: no proxy from the
	// environment, and no redirect, to which Go would copy X-Vault-Token.
	// Go's client and Vault's each follow redirects, so both are told not to.
	// Every call goes to one host, and Go keeps only 2 idle connections per
	// host by default, so a burst of signatures would open and close many.
	// A reload makes a new client, and the idle timeout closes what the one
	// before it left open.
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		IdleConnTimeout:     90 * time.Second,
	}

	// The socket is dialled here: the client takes a socket's path undecoded
	// and only as what follows "unix://".
	if u, err := url.Parse(address); err == nil && u.Scheme == "unix" {
		socket := u.Path
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
		address = "http://transit"
	}

	c, err := api.NewClient(&api.Config{
		Address: address,
		HttpClient: &http.Client{
			Transport: capped{tr},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		DisableRedirects: true,
		// The Breaker and the Window decide when to call again.
		MaxRetries: 0,
	})
	if err != nil {
		// Also for a VAULT_* variable the client can't read, though none applies.
		return nil, fmt.Errorf("transit client: %w", err)
	}

	// The client takes a token, a namespace, headers and response wrapping
	// from VAULT_TOKEN, VAULT_NAMESPACE, VAULT_HEADERS and VAULT_WRAP_TTL; the
	// configuration alone decides.
	c.SetToken(token)
	c.SetHeaders(http.Header{
		api.RequestHeaderName: {"true"},
		"Content-Type":        {"application/json"},
	})
	c.SetWrappingLookupFunc(func(string, string) string { return "" })

	return &Transit{
		c:       c,
		sign:    prefix + "/sign/" + key,
		keys:    prefix + "/keys/" + key,
		version: version,
	}, nil
}

// capped cuts every answer off at maxResponse, so a server that sends more
// costs no more memory; what is cut off doesn't parse. It has no
// CloseIdleConnections, which the client calls after every answer it could
// have tried again, such as a 429: the connections kept for reuse stay.
type capped struct{ http.RoundTripper }

func (c capped) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(r)
	if err == nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, maxResponse), resp.Body}
	}

	return resp, err
}

// Sign implements Backend.
func (t *Transit) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	body, err := json.Marshal(map[string]any{
		"input":       base64.StdEncoding.EncodeToString(msg),
		"key_version": t.version,
	})
	if err != nil {
		return nil, err
	}

	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}

	err = t.do(ctx, &out, func(ctx context.Context) (*api.Response, error) {
		return t.c.Logical().WriteRawWithContext(ctx, t.sign, body)
	})
	if err != nil {
		return nil, fmt.Errorf("transit sign: %w", err)
	}

	// "vault:v<N>:<base64>"
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 {
		return nil, errors.New("transit sign: malformed signature")
	}

	return base64.StdEncoding.DecodeString(parts[2])
}

// PublicKey reads the public key of the configured key version, which needs
// read access to the key in addition to sign.
func (t *Transit) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	var out struct {
		Data struct {
			Type string `json:"type"`
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}

	err := t.do(ctx, &out, func(ctx context.Context) (*api.Response, error) {
		return t.c.Logical().ReadRawWithContext(ctx, t.keys)
	})
	if err != nil {
		return nil, fmt.Errorf("transit key: %w", err)
	}

	if out.Data.Type != "ed25519" {
		return nil, fmt.Errorf("transit key: type %q, not ed25519", out.Data.Type)
	}

	k, ok := out.Data.Keys[strconv.Itoa(t.version)]
	if !ok {
		return nil, fmt.Errorf("transit key: no version %d", t.version)
	}

	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("transit key: malformed public key")
	}

	return ed25519.PublicKey(pub), nil
}

// do makes one call to Transit within transitTimeout and decodes its answer
// into out. Only a 2xx is an answer: the client would read a redirect's body
// as one. The body is not part of an error: a server can echo the request.
func (t *Transit) do(
	ctx context.Context,
	out any,
	call func(context.Context) (*api.Response, error),
) error {
	ctx, cancel := context.WithTimeout(ctx, transitTimeout)
	defer cancel()

	resp, err := call(ctx)

	if resp != nil && resp.StatusCode == http.StatusForbidden && t.TokenSource != nil {
		// A 403 may mean the token expired and was renewed where it is read
		// from: read it again and, if it isn't the one in use, try once
		// more. Another call may have put it in use meanwhile; then the 403
		// stands, or was the old token's and the next call succeeds.
		fresh, rerr := t.TokenSource()
		if fresh = strings.TrimSpace(fresh); rerr == nil && fresh != t.c.Token() {
			resp.Body.Close()
			t.c.SetToken(fresh)
			resp, err = call(ctx)
		}
	}

	if resp != nil {
		defer resp.Body.Close()

		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
	}

	if err != nil {
		return err
	}

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode: %w", err)
	}

	return nil
}
