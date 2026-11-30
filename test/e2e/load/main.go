// Command load sends GET requests for one URL from a number of connections
// for a while and prints how many were answered per second, and how long the
// answers took. The end-to-end script runs it through the gateway and, for
// comparison, straight to the origin: see docs/testing.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"
)

type result struct {
	Connections int     `json:"connections"`
	Seconds     float64 `json:"seconds"`
	Requests    int     `json:"requests"`
	PerSecond   float64 `json:"per_second"`
	P50Ms       float64 `json:"p50_ms"`
	P99Ms       float64 `json:"p99_ms"`
	// Other counts the answers with another status than -status, and the
	// requests without an answer.
	Other int `json:"other"`
}

func main() {
	target := flag.String("url", "", "the URL to request")
	proxy := flag.String("proxy", "", "the HTTP proxy to send through; none sends directly")
	ca := flag.String("ca", "", "a PEM file with the CA to trust for a direct https request")
	connections := flag.Int("c", 16, "connections, each sending one request after another")
	duration := flag.Duration("d", 10*time.Second, "how long to send")
	status := flag.Int("status", http.StatusOK, "the status an answer must have")
	flag.Parse()

	transport := &http.Transport{MaxIdleConnsPerHost: *connections, MaxConnsPerHost: *connections}
	if *proxy != "" {
		u, err := url.Parse(*proxy)
		if err != nil {
			fatal(err)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}

	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	var (
		mu    sync.Mutex
		took  []time.Duration
		other int
		wg    sync.WaitGroup
	)
	start := time.Now()
	for range *connections {
		wg.Go(func() {
			var mine []time.Duration
			miss := 0
			for ctx.Err() == nil {
				t := time.Now()
				if get(ctx, client, *target) == *status {
					mine = append(mine, time.Since(t))
				} else if ctx.Err() == nil {
					miss++
				}
			}
			mu.Lock()
			took, other = append(took, mine...), other+miss
			mu.Unlock()
		})
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()

	slices.Sort(took)
	r := result{Connections: *connections, Seconds: elapsed, Requests: len(took), Other: other}
	if len(took) > 0 {
		r.PerSecond = float64(len(took)) / elapsed
		r.P50Ms = ms(took[len(took)/2])
		r.P99Ms = ms(took[len(took)*99/100])
	}
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fatal(err)
	}
}

// get returns the status of the answer to a GET for target, or 0 without one.
func get(ctx context.Context, client *http.Client, target string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0
	}
	return resp.StatusCode
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "load:", err)
	os.Exit(1)
}
