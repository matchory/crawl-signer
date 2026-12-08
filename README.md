# crawl-signer

An [Envoy](https://www.envoyproxy.io) external processor that turns Envoy into a crawl gateway. Your crawlers send
plain HTTP requests through it. Each request that leaves has been checked against fixed rules and the origin's
robots.txt. It carries the crawler's identity: a `User-Agent`, and a [Web Bot
Auth](https://datatracker.ietf.org/wg/webbotauth/about/) signature ([RFC
9421](https://www.rfc-editor.org/rfc/rfc9421)) that Cloudflare and other sites verify to recognise your bot.

The crawlers never hold the signing key, and they can't change what they send as. One gateway gives every
crawler the same identity, from addresses only the gateway uses.

```mermaid
flowchart LR
    caller[Crawler] -- "GET http://example.com/page" --> envoy[Envoy]
    envoy <-- "ext_proc" --> signer[crawl-signer]
    signer -. "robots.txt, through Envoy" .-> envoy
    signer -- "sign" --> key[(Signing key:<br/>file or Transit)]
    envoy -- "GET https://example.com/page<br/>User-Agent, Signature-Agent,<br/>Signature-Input, Signature" --> origin[Origin]
```

## What it enforces

For every request, in this order:

- **Rules.** `GET` or `HEAD`, no body, the scheme's default port, and a hostname or public address as the target.
  Literal internal addresses are refused in every spelling, including IPv4 embedded in IPv6.
- **robots.txt.** The origin's rules for your product token, per [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309)
  and Google's parser. If robots.txt can't be fetched and no copy is cached, the request is refused.
- **Identity.** crawl-signer sets `User-Agent`, `From`, `Signature-Agent`, `Signature-Input` and `Signature`, and
  leaves the caller's other headers alone. Your route config decides which headers stay private, such as cookies,
  credentials and tracing headers, with `request_headers_to_remove`. The example removes the common ones.

Callers send `http://` URLs, as to any HTTP proxy, and the gateway fetches them over https; `CONNECT` tunnels and
headless browsers aren't supported ([why](docs/explanation/limitations.md#https-urls-and-browsers)).

A request crawl-signer can't decide on is refused, never sent unchecked. Each refusal says why in an
`X-Crawl-Gateway-Refusal` header, and every verdict reaches Envoy's access log and a Prometheus counter.

## Quick start

With Envoy on the host and `examples/envoy.yaml` as its configuration, generate a key and start crawl-signer:

```bash
openssl genpkey -algorithm ed25519 -out /etc/crawl-signer/key.pem
crawl-signer -config /etc/crawl-signer/config.json
```

```json
{
  "listen": "/run/crawl-signer/grpc.sock",
  "envoy_socket": "/run/envoy/internal.sock",
  "user_agent": "Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example.com)",
  "signature_agent": "https://bot.example.com",
  "robots_agent": "ExampleBot",
  "robots_cache_bytes": 67108864,
  "signing_key": { "private_key": { "filename": "/etc/crawl-signer/key.pem" } }
}
```

Then send a request through it, as through any HTTP proxy:

```bash
curl --proxy http://127.0.0.1:3128 http://example.com/
```

Or run both in containers, from a checkout, on a Linux host with Docker:

```bash
cd examples
openssl genpkey -algorithm ed25519 -out key.pem && chmod 0644 key.pem
docker compose up -d
```

[Getting started](docs/getting-started.md) covers the whole setup, from download to a verified signature.

## Before you deploy it

Envoy's configuration is part of what crawl-signer guarantees: it can only refuse what Envoy asks it about. Start
from [`examples/envoy.yaml`](examples/envoy.yaml), and read [Deploy with Envoy](docs/guides/deploy-with-envoy.md)
and the [guarantees](docs/reference/guarantees.md) before callers on other hosts use the gateway.

> [!WARNING]
> crawl-signer refuses internal addresses written in a URL, but not a public name that resolves to one, such as a
> name a crawled page links to that points at `169.254.169.254`. Only the host's firewall stops Envoy from connecting
> there, and neither the quick start nor `examples/compose.yaml` sets one up:
> [restrict what Envoy can reach](docs/guides/deploy-with-envoy.md#3-restrict-what-envoy-can-reach) before the
> gateway fetches URLs you didn't choose.

crawl-signer refuses a request that comes sooner than the origin's `Crawl-delay` allows, with `429` and `Retry-After`,
but doesn't otherwise limit request rates. Your crawlers' scheduler has to.
[Limitations](docs/explanation/limitations.md) lists the rest.

## Documentation

- [Getting started](docs/getting-started.md)
- Guides: [deploy with Envoy](docs/guides/deploy-with-envoy.md),
  [deploy on Kubernetes](docs/guides/deploy-on-kubernetes.md),
  [run several gateways](docs/guides/run-several-gateways.md),
  [share pacing between gateways](docs/guides/share-pacing-between-gateways.md),
  [take requests by hostname suffix](docs/guides/take-requests-by-hostname-suffix.md),
  [choose a signing key](docs/guides/choose-a-signing-key.md),
  [become a verified bot](docs/guides/become-a-verified-bot.md),
  [verify a release](docs/guides/verify-a-release.md), [troubleshoot](docs/guides/troubleshoot.md)
- Reference: [configuration](docs/reference/config.md), [refusals](docs/reference/refusals.md),
  [Envoy interface](docs/reference/envoy-interface.md), [metrics](docs/reference/metrics.md),
  [compatibility](docs/reference/compatibility.md)
- Explanation: [what crawl-signer is for](docs/explanation/what-crawl-signer-is-for.md),
  [how a request flows](docs/explanation/how-a-request-flows.md),
  [robots.txt](docs/explanation/robots-txt.md), [signatures](docs/explanation/signatures.md),
  [limitations](docs/explanation/limitations.md)
- [Testing](docs/testing.md), [contributing](CONTRIBUTING.md), [security policy](SECURITY.md)

## License

[Mozilla Public License 2.0](LICENSE)
