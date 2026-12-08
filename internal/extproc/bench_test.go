package extproc

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/matchory/crawl-signer/internal/robots"
	"github.com/matchory/crawl-signer/internal/sign"
)

type benchFetcher struct{}

func (benchFetcher) Fetch(context.Context, robots.Origin, string) (robots.Result, error) {
	return robots.Result{
		Status: 200,
		Body:   []byte("User-agent: *\nDisallow: /private\nDisallow: /*.pdf$\nAllow: /\n"),
	}, nil
}

// BenchmarkDecide measures one decision with the real cache, pacer and
// signer, a local key and a robots.txt fetch that answers at once: what
// crawl-signer itself costs per request. "one origin" is the cached path;
// "new origins" parses a robots.txt and signs for every request, and fills
// the cache, the pacer and the signature window, whose sweeps it includes.
func BenchmarkDecide(b *testing.B) {
	_, priv, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	key, err := sign.NewLocalKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		b.Fatal(err)
	}

	for _, c := range []struct {
		name    string
		origins uint64
	}{{"one origin", 1}, {"new origins", 1 << 62}} {
		b.Run(c.name, func(b *testing.B) {
			cache := robots.NewCache(benchFetcher{}, "ExampleBot", 1<<30, time.Now)
			pacer := robots.NewPacer(cache.Delay, time.Minute, time.Hour, time.Now)
			signer := sign.NewSigner(
				key,
				sign.Agent{URL: "https://bot.example.com"},
				sign.Cover{},
				"k",
				time.Now,
			)
			srv := New(cfg, cache, Local(pacer), signer)

			var n atomic.Uint64
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					host := "h" + strconv.FormatUint(n.Add(1)%c.origins, 10) + ".example"
					req := request(":authority", host)
					resp, _ := srv.requestHeaders(
						context.Background(),
						req,
						req.GetRequestHeaders(),
					)
					if resp.GetRequestHeaders() == nil {
						b.Fatalf("refused: %v", resp)
					}
				}
			})
		})
	}
}
