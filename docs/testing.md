# Testing

crawl-signer has five kinds of test. Each answers a different question, and CI runs all of them.

| Kind | Where | Runs | Answers |
| --- | --- | --- | --- |
| Unit | `*_test.go` in each package | `make test`, on every push | Does each rule, cache and conversion behave as specified? |
| Fuzz | `fuzz_test.go` in `rules`, `authority`, `sign`, `robots` and `extproc` | weekly, 10 minutes per target | Does any input make crawl-signer accept what it must refuse, sign what it mustn't, or crash? |
| Guarantee check | `guarantees_test.go` | `make test`, on every push | Does every guarantee in [Guarantees](reference/guarantees.md) have a test that proves it? |
| End-to-end | `test/e2e/run.sh` | `make e2e`, on every pull request | Do Envoy, crawl-signer and a signing key together send what a verifier accepts, and refuse what they should? |
| Kubernetes | `test/e2e/kubernetes.sh` | `make e2e-kubernetes`, on every pull request | Does `examples/kubernetes.yaml` start, and do its network policies keep strangers out and the gateway from internal addresses? |

## Unit tests

```bash
make test                                   # everything, with the race detector
go test ./internal/robots/ -run TestTTL     # one package, one group
```

Time is passed in as a function, so cache tests move a fake clock instead of sleeping. Envoy, the signing key
and origins are replaced by small fakes behind the interfaces `extproc`, `sign` and `robots` define; Transit and
the robots.txt fetcher are tested against HTTP servers on Unix sockets.

## Fuzz tests

```bash
go test -run='^$' -fuzz='^FuzzCheck$' -fuzztime=30s ./internal/rules/
go test -run='^$' -fuzz='^FuzzSignatureAuthority$' -fuzztime=30s ./internal/sign/
go test -run='^$' -fuzz='^FuzzCanonical$' -fuzztime=30s ./internal/authority/
go test -run='^$' -fuzz='^FuzzPlain$' -fuzztime=30s ./internal/authority/
go test -run='^$' -fuzz='^FuzzParse$' -fuzztime=30s ./internal/robots/
go test -run='^$' -fuzz='^FuzzMatches$' -fuzztime=30s ./internal/robots/
go test -run='^$' -fuzz='^FuzzDisallowAll$' -fuzztime=30s ./internal/robots/
go test -run='^$' -fuzz='^FuzzMaxAge$' -fuzztime=30s ./internal/robots/
go test -run='^$' -fuzz='^FuzzGroups$' -fuzztime=30s ./internal/robots/
go test -run='^$' -fuzz='^FuzzHeaders$' -fuzztime=30s ./internal/extproc/
```

Each target checks a property against something other than the code under test: `FuzzCheck` against `net/netip`'s own
classification of addresses, `FuzzGroups` against grobotstxt's own matcher, `FuzzSignatureAuthority` that the signature
base keeps exactly three lines, `FuzzHeaders` that the identity headers are always the gateway's and nothing else is
removed.

A failing input is saved under the package's `testdata/fuzz/`; commit it with the fix, and it becomes a regression
test. The weekly run keeps its corpus in the Actions cache from one run to the next, and opens an issue when it finds a
failing input.

## Guarantees

[Guarantees](reference/guarantees.md) publishes them as headings of the form `### C1: …` (compliance) or `### I1: …`
(integrity). A test that proves one says so in its doc comment:

```go
// Guards: I2
func FuzzHeaders(f *testing.F) {
```

The end-to-end script marks its sections the same way, with `# Guards: C1` followed by lines that run a `check`
before the next empty line. `TestEveryGuaranteeIsGuarded` fails when a published guarantee has no guard, when a guard
names a guarantee that isn't published, and when a marker marks no test. A marker says which guarantee a test is
about, not that the test covers all of it. Run it with `-v` to list the files guarding each guarantee:

```bash
go test -v -run TestEveryGuaranteeIsGuarded .
```

## End-to-end test

```bash
make e2e
```

It needs Docker with Compose, Go, `jq` and `openssl`, and runs on Linux and macOS. It builds crawl-signer and the test
origin for Docker's architecture, then starts, from `test/e2e/compose.yaml`:

| Container | Role |
| --- | --- |
| `envoy` | Envoy with `examples/envoy.yaml`, unchanged, trusting a CA the test creates |
| `signer` | crawl-signer |
| `origin` | `test/e2e/origin`: one site under several names with different robots.txt answers, which verifies every request's signature with [httpsign](https://github.com/yaronf/httpsign), an implementation of RFC 9421 that is not crawl-signer's, and answers with what it received. As `bot.example.com`, it is the bot's own site, forwarding the key directory to crawl-signer |
| `openbao`, `vault` | OpenBao and Vault in dev mode, for the Transit key |
| `cloudflare` | Cloudflare's verifiers, built from crates.io in `test/e2e/cloudflare`: `wba-verify` checks a request's signature with the `web-bot-auth` crate, and `http-signature-directory` checks the key directory |
| `client` | `curl`, in Envoy's network namespace, as a caller on the gateway host |
| `signer2`, `envoy2`, `front`, `front-client` | A second gateway, Envoy with `examples/front-envoy.yaml` in front of both, and a caller of it |
| `redis` | Redis without persistence, with the ACL [Share pacing between gateways](guides/share-pacing-between-gateways.md) gives, as the pacing store two gateways share |
| `firewall` | `nft`, in Envoy's network namespace, to load `examples/firewall.nft` there and nowhere else |

It runs three times: with a private key file, with a Transit key in OpenBao and a token from the environment, and
with a Transit key in Vault. Each run
checks that an allowed request arrives over TLS with a signature that both the test origin and Cloudflare's verifier
accept, the configured identity and the caller's other headers, without those the route removes; that a host given
the dictionary form of `Signature-Agent`, the default, gets a signature the test origin accepts; that Cloudflare's
validator accepts the key directory; that a caller can't replace the signature, the `User-Agent` or the scheme; that
robots.txt is applied through a 404, a 503 and a redirect, and `Crawl-delay` with a 429; that a site's changed
robots.txt applies once the command, the admin listener or `SIGUSR1` asks for it again; that the rules refuse a POST,
a body, another port and internal addresses; that Envoy's access log and the metrics record the verdicts; that
nothing is sent once crawl-signer stops; that a host with a `Crawl-delay` waits for it once crawl-signer has started
again; and that `-check-envoy` finds no difference between the running Envoy and E1.

The run with a private key also swaps the signing key and the published key in the configuration and sends
`SIGHUP`: the next request must carry a signature Cloudflare's verifier accepts for the new key, and the directory
must still validate. The runs with Transit pause the Transit server: a host with a cached signature is still
fetched, one without is refused as `signing`, and the same request is signed once the server answers again.

A fourth run puts `examples/front-envoy.yaml`, unchanged, in front of two gateways, whose `callers` listener is
opened to it. It checks that every spelling of a host with a `Crawl-delay` reaches the gateway that paces it, that
both gateways answer for some of 20 hosts, and that one answers for all of them once the other has stopped.

A fifth run gives two gateways one pacing store in Redis, with nothing in front of them, and sends requests to one
origin through each. It checks that a request through the second gateway waits for the `Crawl-delay` a request
through the first started; that a `Retry-After` the first gateway saw holds the origin at the second; that the
metrics count the calls to Redis; that a request is refused as `pacing` while Redis is stopped and goes through once
it is back; and that a Redis that came back empty starts the start-time rule.

A sixth run adds `examples/suffix.lua`, unchanged, before `ext_proc`. It checks that a request for a name with the
suffix reaches the origin under the name without it, with a signature for that name, and that robots.txt and the
refusal of internal addresses apply to that name.

A seventh run has signatures cover `@method`, `@path`, `@query` and `@target-uri`, with a nonce. It checks that the
test origin accepts such a signature; that Cloudflare's crate verifies it over the component values the wrapper
derives as RFC 9421 does; that a `HEAD` request's verifies; and that so does one for a path Envoy forwards as
received, a host in upper case and a host with the scheme's port.

An eighth run loads `examples/firewall.nft`, unchanged, into Envoy's network namespace. Every origin of the test has a
private address, as a public name that resolves to an internal address has, so a request that went through before
must now end at the firewall: the robots.txt fetch for a name not asked for before fails to connect, the request is
refused as `robots-unavailable`, and the table's reject counter has counted the connection. The rules reach Envoy's
container only, never the host that runs the test.

`ENVOY_VERSION`, `OPENBAO_VERSION` and `VAULT_VERSION` choose the versions, and the script records the image digest
of each: a new version needs its digest added to `run.sh`. The Redis image and the Rust image that builds
Cloudflare's verifiers are pinned the same way, and `test/e2e/cloudflare/Cargo.lock` pins the verifiers'
dependencies. CI runs the newest release of Envoy's two latest minors.
`E2E_PAUSE=600` keeps the containers running for ten minutes after a failure.

## Kubernetes test

```bash
make e2e-kubernetes
```

It needs Docker, `kubectl`, Go and [kind](https://kind.sigs.k8s.io), and CI runs it on every pull request. It
creates a kind cluster, applies `examples/kubernetes.yaml` with the crawl-signer of the checkout in place of the
released image, and deletes the cluster afterwards. `KUBE_CONTEXT=<context> make e2e-kubernetes` uses a cluster you
already have, whose nodes must see your Docker's images, and removes only its namespace.

It checks that the pod becomes ready, that a labelled caller gets crawl-signer's refusal of a `POST` through the
Service, that `-check-envoy` passes inside the pod, that a pod without the label can't connect, and that a request
for a web server inside the cluster is refused as `robots-unavailable`, though the caller reaches that server
directly. The last two fail on a cluster that doesn't enforce `NetworkPolicy`. Then it puts another key into the
Secret and waits for crawl-signer to reload it, in the same pod and without a restart.

## Load test

```bash
make load                                  # with a private key
E2E_LOAD=transit test/e2e/run.sh           # with a Transit key in OpenBao
```

It starts the end-to-end test's containers and runs `test/e2e/load` in Envoy's network namespace: a number of
connections, each sending one `GET` after another for 10 seconds, first through the gateway and then straight to
the test origin over TLS. All requests are for one page of one host. After the first, crawl-signer has the host's
robots.txt and signature cached, so the test measures Envoy, the `ext_proc` stream and crawl-signer's decision, and
no signing key.

One run on a laptop with an Apple M3 Pro, with Envoy 1.40.2, crawl-signer, the origin and the load generator sharing
12 cores in Docker's Linux VM:

| Connections | Through the gateway | p50 | p99 | Straight to the origin | p50 | p99 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1,800 requests/s | 0.41 ms | 2.4 ms | 11,300 requests/s | 0.06 ms | 0.60 ms |
| 16 | 7,300 requests/s | 1.8 ms | 7.5 ms | 38,300 requests/s | 0.20 ms | 4.3 ms |
| 64 | 13,200 requests/s | 4.2 ms | 14 ms | 49,300 requests/s | 0.68 ms | 7.7 ms |
| 256 | 17,600 requests/s | 13 ms | 51 ms | 72,100 requests/s | 1.8 ms | 20 ms |

No request failed. Two runs on this machine differ by up to half, and a run with a Transit key is within that
difference: a cached signature costs no call to Transit. Read the table as an order of magnitude. The gateway adds
about 0.35 ms to a request at one connection, and one gateway answers several thousand requests per second.

`BenchmarkDecide` measures crawl-signer's own part of that, one decision without Envoy:

```bash
go test -run='^$' -bench=BenchmarkDecide ./internal/extproc/
```

## What no test covers

- Cloudflare's service itself. The test runs Cloudflare's published verifier and validator, not Cloudflare's
  network. [Become a verified bot](guides/become-a-verified-bot.md#check-it-works) shows the endpoint that asks the
  network itself; a request from the example gateway with an unregistered key gets its `401` there, the answer for
  a well-formed signature with an unknown key.
- Throughput and latency in CI, or on hardware like yours. The [load test](#load-test) is run by hand, and its
  numbers are one machine's.
- A crawl of many origins under load. The load test asks for one host, so every request finds its robots.txt and
  its signature cached.
- A request from a pod to an origin on the internet. The Kubernetes test has no public origin inside its cluster,
  so it shows that the egress policy keeps the gateway from internal addresses, not that it lets public ones
  through. That was checked by hand, with the commands of [Deploy on Kubernetes](guides/deploy-on-kubernetes.md).
- The systemd units in [Deploy with Envoy](guides/deploy-with-envoy.md), and the firewall table on a host: the test
  loads it in a container, where Envoy runs as root and `envoy` names that user.
