// Package directory serves the Web Bot Auth key directory: the public parts
// of the signing key and of the keys published beside it, as a JSON Web Key
// Set, signed with each key to prove that the directory's owner holds it.
package directory

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/matchory/crawl-signer/internal/authority"
	"github.com/matchory/crawl-signer/internal/sign"
)

// Path is where verifiers look for the directory.
const Path = "/.well-known/http-message-signatures-directory"

const (
	mediaType = "application/http-message-signatures-directory+json"
	validity  = time.Hour
	// refresh is when to re-sign before expiry. It is longer than the
	// Cache-Control max-age, so a cached copy still holds a valid signature.
	refresh = 10 * time.Minute
	maxAge  = "max-age=300"
)

type signature struct {
	params, value string
}

// Key is a key the directory lists: its public part, and the backend that
// signs with it.
type Key struct {
	Backend sign.Backend
	Public  ed25519.PublicKey
}

// Directory is an http.Handler for the key directory.
type Directory struct {
	keys      []Key
	keyids    []string
	authority string
	body      []byte
	digest    string
	now       func() time.Time
	w         *sign.Window[[]signature]
}

// New returns a Directory listing keys, each of which signs it, for the
// authority of agentURL, the Signature-Agent: whatever Host a request names,
// the proof only holds for that authority, so a copy elsewhere doesn't verify.
// Listing a key beside the signing key lets verifiers know it before or after
// it signs requests, so a rotation doesn't fail verification.
func New(keys []Key, agentURL string, now func() time.Time) (*Directory, error) {
	if len(keys) == 0 {
		return nil, errors.New("directory: no key")
	}

	u, err := url.Parse(agentURL)
	if err != nil || u.Scheme != "https" {
		return nil, errors.New("directory: signature_agent must be an https:// URL")
	}

	host := authority.Canonical("https", u.Host)
	if host == "" {
		return nil, fmt.Errorf("directory: invalid authority %q", u.Host)
	}

	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(keys))}
	keyids := make([]string, len(keys))
	for i, k := range keys {
		set.Keys[i] = jose.JSONWebKey{Key: k.Public}
		if keyids[i], err = sign.Thumbprint(k.Public); err != nil {
			return nil, fmt.Errorf("directory: %w", err)
		}
	}

	body, err := json.Marshal(set)
	if err != nil {
		return nil, fmt.Errorf("directory: %w", err)
	}
	sum := sha256.Sum256(body)

	return &Directory{
		keys:      keys,
		keyids:    keyids,
		authority: host,
		body:      body,
		digest:    "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":",
		now:       now,
		w:         sign.NewWindow[[]signature](int64(refresh/time.Second), 0),
	}, nil
}

// ServeHTTP answers GET and HEAD for Path. Without a valid signature it
// answers 503, since an unsigned directory fails verification anyway.
func (d *Directory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)

		return
	}

	sigs, err := d.signatures(r.Context())
	if err != nil {
		http.Error(w, "directory signature unavailable", http.StatusServiceUnavailable)
		return
	}

	inputs := make([]string, len(sigs))
	values := make([]string, len(sigs))
	for i, sig := range sigs {
		label := "sig" + strconv.Itoa(i+1)
		inputs[i] = label + "=" + sig.params
		values[i] = label + "=:" + sig.value + ":"
	}

	h := w.Header()
	h.Set("Content-Type", mediaType)
	h.Set("Content-Digest", d.digest)
	h.Set("Cache-Control", maxAge)
	h.Set("Signature-Input", strings.Join(inputs, ", "))
	h.Set("Signature", strings.Join(values, ", "))

	if r.Method == http.MethodHead {
		return
	}

	_, _ = w.Write(d.body)
}

// signatures returns the cached signatures, one per key, re-signing within
// refresh of their expiry. If re-signing fails, unexpired signatures are
// still served. Without a signature from every key there is none: a listed
// key that doesn't sign would fail verification.
func (d *Directory) signatures(ctx context.Context) ([]signature, error) {
	created := d.now().Unix()

	return d.w.Get("", created, func() ([]signature, int64, error) {
		expires := created + int64(validity/time.Second)
		sigs := make([]signature, len(d.keys))

		for i, k := range d.keys {
			base, params := sign.Params{
				Components: []sign.Component{
					{ID: `"@authority";req`, Value: d.authority},
					{ID: `"content-digest"`, Value: d.digest},
				},
				Created: created,
				Expires: expires,
				KeyID:   d.keyids[i],
				Tag:     "http-message-signatures-directory",
			}.Base()

			raw, err := k.Backend.Sign(context.WithoutCancel(ctx), []byte(base))
			if err != nil {
				return nil, 0, err
			}

			sigs[i] = signature{params: params, value: base64.StdEncoding.EncodeToString(raw)}
		}

		return sigs, expires, nil
	})
}
