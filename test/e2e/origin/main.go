// Command origin is the website in the end-to-end test. It serves robots.txt
// files that differ by host and answers every other request with what it
// received, including whether the request's Web Bot Auth signature verifies.
//
// It verifies signatures with another implementation of RFC 9421 than
// crawl-signer's, github.com/yaronf/httpsign, the way a site that checks them
// would: the test then shows that crawl-signer's signatures verify, not that
// its code agrees with itself.
package main

import (
	"crypto"
	"crypto/ed25519"
	_ "crypto/sha256" // registers crypto.SHA256, which the thumbprint hashes with
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/yaronf/httpsign"
)

// changed is whether changes.test disallows /page at the moment.
var changed atomic.Bool

// robotsETag names the robots.txt most of the origin's names serve.
const robotsETag = `"robots-1"`

const robots = `User-agent: *
Disallow: /

User-agent: ExampleBot
Disallow: /private
Allow: /
`

type answer struct {
	Method    string              `json:"method"`
	Host      string              `json:"host"`
	Path      string              `json:"path"`
	TLS       bool                `json:"tls"`
	Headers   map[string][]string `json:"headers"`
	Signature string              `json:"signature"`
	// AgentForm is "string" or "dictionary": the Signature-Agent form the
	// request used.
	AgentForm string `json:"agent_form"`
	// Components are the components sig1 covers, as Signature-Input lists
	// them, and Nonce whether it has a nonce parameter.
	Components []string `json:"components"`
	Nonce      bool     `json:"nonce"`
}

// covered reads the components and whether there is a nonce from the
// Signature-Input value of sig1.
func covered(input string) ([]string, bool) {
	inner, params, ok := strings.Cut(strings.TrimPrefix(input, "sig1=("), ")")
	if !ok {
		return nil, false
	}

	return strings.Fields(inner), strings.Contains(params, ";nonce=")
}

func main() {
	pubFile := flag.String(
		"public-key",
		"",
		"file with the base64 Ed25519 public key signatures must verify with",
	)
	certFile := flag.String("cert", "", "TLS certificate")
	keyFile := flag.String("key", "", "TLS key")
	directory := flag.String(
		"directory",
		"",
		"URL that bot.example.com, the bot's own site, forwards requests to",
	)
	thumbprint := flag.String(
		"thumbprint",
		"",
		"print the JWK thumbprint of this base64 Ed25519 public key and exit",
	)
	genkey := flag.String(
		"genkey",
		"",
		"write a new Ed25519 key to signing.pem (PKCS #8) and its public part to public-key (base64) in this directory, and exit",
	)
	flag.Parse()

	if *genkey != "" {
		if err := genKey(*genkey); err != nil {
			log.Fatal(err)
		}

		return
	}

	if *thumbprint != "" {
		pub, err := base64.StdEncoding.DecodeString(*thumbprint)
		if err != nil {
			log.Fatal(err)
		}

		keyid, err := jwkThumbprint(pub)
		if err != nil {
			log.Fatal(err)
		}

		fmt.Println(keyid)

		return
	}

	dir, err := url.Parse(*directory)
	if err != nil {
		log.Fatal(err)
	}

	h := handler(httputil.NewSingleHostReverseProxy(dir), func() ed25519.PublicKey {
		b, err := os.ReadFile(*pubFile)
		if err != nil {
			return nil
		}

		pub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))

		return pub
	})

	errc := make(chan error, 2)

	go func() {
		srv := &http.Server{Addr: ":80", Handler: h, ReadHeaderTimeout: 5 * time.Second}
		errc <- srv.ListenAndServe()
	}()

	go func() {
		srv := &http.Server{Addr: ":443", Handler: h, ReadHeaderTimeout: 5 * time.Second}
		errc <- srv.ListenAndServeTLS(*certFile, *keyFile)
	}()

	log.Fatal(<-errc)
}

// serveRobots answers a request for /robots.txt as the site host names
// does.
func serveRobots(w http.ResponseWriter, r *http.Request, host string) {
	switch host {
	case "norobots.test":
		http.NotFound(w, r)
	case "broken.test":
		http.Error(w, "down", http.StatusServiceUnavailable)
	case "slow.test":
		_, _ = w.Write([]byte("User-agent: *\nCrawl-delay: 30\n"))
	case "moved.test":
		http.Redirect(w, r, "https://origin.test/robots.txt", http.StatusMovedPermanently)
	case "changes.test":
		if changed.Load() {
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /page\n"))
		} else {
			_, _ = w.Write([]byte("User-agent: *\nDisallow:\n"))
		}
	default:
		// As a site with validators does: a fetch that names the
		// copy it holds gets a 304 in place of the file.
		w.Header().Set("ETag", robotsETag)
		if r.Header.Get("If-None-Match") == robotsETag {
			w.WriteHeader(http.StatusNotModified)

			return
		}

		_, _ = w.Write([]byte(robots))
	}
}

// handler reads the public key per request, so the test can start the
// origin before it knows the key. bot.example.com is the bot's own site,
// which forwards to crawl-signer's key directory, as an operator's would.
func handler(site http.Handler, publicKey func() ed25519.PublicKey) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")

		if host == "bot.example.com" {
			site.ServeHTTP(w, r)

			return
		}

		if r.URL.Path == "/robots.txt" {
			serveRobots(w, r, host)

			return
		}

		// changes.test changes its robots.txt, there and back, with each
		// request for /flip.
		if host == "changes.test" && r.URL.Path == "/flip" {
			changed.Store(!changed.Load())
		}

		// A request with the query parameter busy is asked to wait, as a
		// site that rate-limits would.
		if r.URL.Query().Has("busy") {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "busy", http.StatusTooManyRequests)

			return
		}

		a := answer{
			Method:  r.Method,
			Host:    r.Host,
			Path:    r.URL.RequestURI(),
			TLS:     r.TLS != nil,
			Headers: r.Header,
		}

		a.Signature = "valid"
		a.AgentForm = "string"

		if strings.HasPrefix(r.Header.Get("Signature-Agent"), "sig1=") {
			a.AgentForm = "dictionary"
		}

		if err := verify(r, publicKey()); err != nil {
			a.Signature = err.Error()
		}

		a.Components, a.Nonce = covered(r.Header.Get("Signature-Input"))

		// A HEAD answer has no body to report the verdict in.
		if r.Method == http.MethodHead && a.Signature != "valid" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a)
	})
}

// verify checks the request's signature as RFC 9421 and the Web Bot Auth
// draft describe it: by this key, under its thumbprint as keyid, tagged
// web-bot-auth, not expired, and covering @authority and Signature-Agent.
func verify(r *http.Request, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no public key")
	}

	keyid, err := jwkThumbprint(pub)
	if err != nil {
		return err
	}

	// Signature-Agent is an sf-string, or, in the dictionary form, its
	// member sig1 is, and the signature covers that member.
	fields := httpsign.Headers("@authority")

	agent := r.Header.Get("Signature-Agent")
	if member, ok := strings.CutPrefix(agent, "sig1="); ok {
		agent = member
		fields.AddDictHeader("signature-agent", "sig1")
	} else {
		fields.AddHeader("signature-agent")
	}

	if !strings.HasPrefix(agent, `"https://`) || !strings.HasSuffix(agent, `"`) {
		return fmt.Errorf("unexpected Signature-Agent %q", r.Header.Get("Signature-Agent"))
	}

	// The library checks expires only when there is one, and the draft
	// requires one.
	if !strings.Contains(r.Header.Get("Signature-Input"), ";expires=") {
		return errors.New("the signature has no expires parameter")
	}

	verifier, err := httpsign.NewEd25519Verifier(pub, httpsign.NewVerifyConfig().
		SetKeyID(keyid).
		SetAllowedAlgs([]string{"ed25519"}).
		SetAllowedTags([]string{"web-bot-auth"}).
		SetNotNewerThan(5*time.Second).
		SetNotOlderThan(24*time.Hour), fields)
	if err != nil {
		return err
	}

	return httpsign.VerifyRequest("sig1", *verifier, r)
}

func genKey(dir string) error {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}

	// Readable by the containers, which run as other users.
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	//nolint:gosec // G306: a throwaway test key, read by the signer container.
	if err := os.WriteFile(filepath.Join(dir, "signing.pem"), pemKey, 0o644); err != nil {
		return err
	}

	//nolint:gosec // G306: a public key, read by the origin container.
	return os.WriteFile(
		filepath.Join(dir, "public-key"),
		[]byte(base64.StdEncoding.EncodeToString(pub)+"\n"),
		0o644,
	)
}

// jwkThumbprint is the RFC 7638 thumbprint of an Ed25519 public key.
func jwkThumbprint(pub ed25519.PublicKey) (string, error) {
	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return "", err
	}

	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(sum), nil
}
