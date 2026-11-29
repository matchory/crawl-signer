package sign

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	transitTimeout = 2 * time.Second
	maxResponse    = 64 << 10
)

// Transit signs with an OpenBao or Vault Transit key. The private key stays
// in the server; crawl-signer only sends what it needs signed.
type Transit struct {
	endpoint string // the sign path
	keys     string // the key's read path, for its public key
	version  int
	token    atomic.Pointer[string]
	hc       *http.Client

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
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("transit address: %w", err)
	}

	// The token goes to the configured address only: no proxy from the
	// environment, and no redirect, to which Go would copy X-Vault-Token.
	// Every call goes to one host, and Go keeps only 2 idle connections per
	// host by default, so a burst of signatures would open and close many.
	t := &Transit{version: version, hc: &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			MaxIdleConnsPerHost: maxConns,
			MaxConnsPerHost:     maxConns,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
	base := strings.TrimSuffix(u.String(), "/")

	if u.Scheme == "unix" {
		socket := u.Path
		t.hc.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
			MaxIdleConnsPerHost: maxConns,
			MaxConnsPerHost:     maxConns,
		}
		base = "http://transit"
	}

	t.token.Store(&token)
	prefix := base + "/v1/" + strings.Trim(mount, "/")
	t.endpoint = prefix + "/sign/" + url.PathEscape(key)
	t.keys = prefix + "/keys/" + url.PathEscape(key)

	return t, nil
}

// Sign implements Backend.
func (t *Transit) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, transitTimeout)
	defer cancel()

	body, err := json.Marshal(map[string]any{
		"input":       base64.StdEncoding.EncodeToString(msg),
		"key_version": t.version,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := t.do(req)
	if err != nil {
		return nil, fmt.Errorf("transit sign: %w", err)
	}
	defer resp.Body.Close()

	// The body is not part of the error: a server can echo the request.
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("transit sign: status %d", resp.StatusCode)
	}

	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&out); err != nil {
		return nil, fmt.Errorf("transit sign: decode: %w", err)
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
	ctx, cancel := context.WithTimeout(ctx, transitTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.keys, http.NoBody)
	if err != nil {
		return nil, err
	}

	resp, err := t.do(req)
	if err != nil {
		return nil, fmt.Errorf("transit key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("transit key: status %d", resp.StatusCode)
	}

	var out struct {
		Data struct {
			Type string `json:"type"`
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&out); err != nil {
		return nil, fmt.Errorf("transit key: decode: %w", err)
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

func (t *Transit) do(req *http.Request) (*http.Response, error) {
	used := *t.token.Load()
	resp, err := t.send(req, used)
	if err != nil || resp.StatusCode != http.StatusForbidden || t.TokenSource == nil {
		return resp, err
	}

	// A 403 may mean the token expired and was renewed where it is read
	// from: read it again and, if it changed, try once more.
	fresh, rerr := t.TokenSource()
	fresh = strings.TrimSpace(fresh)
	if rerr != nil || fresh == used {
		return resp, err
	}
	discard(resp)
	t.token.Store(&fresh)
	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		if retry.Body, err = req.GetBody(); err != nil {
			return nil, err
		}
	}
	return t.send(retry, fresh)
}

func (t *Transit) send(req *http.Request, token string) (*http.Response, error) {
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}

	return t.hc.Do(req)
}

// discard drains a little of a response body and closes it, so the
// connection can be reused.
func discard(resp *http.Response) {
	_, _ = io.CopyN(io.Discard, resp.Body, 4<<10)
	resp.Body.Close()
}
