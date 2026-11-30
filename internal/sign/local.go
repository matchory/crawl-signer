package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	_ "crypto/sha256" // registers crypto.SHA256, which Thumbprint hashes with
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// LocalKey signs with an Ed25519 private key held in memory.
type LocalKey struct {
	key ed25519.PrivateKey
}

// NewLocalKey parses an Ed25519 private key: PEM-encoded PKCS #8, as
// "openssl genpkey -algorithm ed25519" writes it, or a JWK with kty "OKP",
// crv "Ed25519", the public part x and the private part d.
func NewLocalKey(b []byte) (*LocalKey, error) {
	b = bytes.TrimSpace(b)
	if bytes.HasPrefix(b, []byte("{")) {
		return parseJWK(b)
	}

	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("signing key: neither a JWK nor a PEM \"PRIVATE KEY\" block")
	}

	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}

	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key: a %T, not an Ed25519 key", k)
	}

	return &LocalKey{key: priv}, nil
}

func parseJWK(b []byte) (*LocalKey, error) {
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(b); err != nil {
		return nil, fmt.Errorf("signing key: JWK: %w", err)
	}

	priv, ok := jwk.Key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New(
			"signing key: JWK is not an Ed25519 private key: kty OKP, crv Ed25519, with d",
		)
	}

	return &LocalKey{key: priv}, nil
}

// Sign implements Backend. It never fails.
func (l *LocalKey) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(l.key, msg), nil
}

// Public returns the public key.
func (l *LocalKey) Public() ed25519.PublicKey {
	pub, _ := l.key.Public().(ed25519.PublicKey)

	return pub
}

// Thumbprint is the RFC 7638 JWK thumbprint of an Ed25519 public key, which
// Web Bot Auth uses as the keyid. A key of another length, or one of the
// few weak points no key pair has, is an error.
func Thumbprint(pub ed25519.PublicKey) (string, error) {
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("public key: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(sum), nil
}
