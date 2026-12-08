# How a request flows

A crawler sends `GET http://example.com/page` to the gateway as to an HTTP proxy. The request reaches the origin as
`GET https://example.com/page` with your bot's identity, or the crawler gets a refusal that says why. Here's what
happens in between.

```mermaid
sequenceDiagram
    participant C as Caller
    participant E as Envoy
    participant S as crawl-signer
    participant K as Signing key
    participant O as Origin

    C->>E: GET http://example.com/page
    E->>S: request headers (ext_proc)
    Note over S: 1. scheme<br/>2. rules<br/>3. Retry-After
    opt no current robots.txt copy
        S->>E: GET http://example.com/robots.txt (internal listener)
        E->>S: request headers, marked internal
        S-->>E: continue, signed
        E->>O: GET https://example.com/robots.txt
        O-->>E: 200
        E-->>S: robots.txt
    end
    Note over S: 4. robots.txt
    opt no current signature for example.com
        S->>K: sign
        K-->>S: signature
    end
    S-->>E: continue: set identity headers
    E->>O: GET https://example.com/page
    O-->>E: 200
    E-->>C: 200
```

1. **Scheme.** https, unless the caller sends `X-Crawl-Scheme: http`
   ([`scheme_header`](../reference/config.md#scheme_header)). Envoy has already chosen the route by the same header.
   Callers send `http://` URLs either way: an `https://` URL would make the client open a `CONNECT` tunnel, which
   hides the request from the gateway and is refused.
2. **Rules.** The method, body, port and target, as
   [C3](../reference/guarantees.md#c3-only-a-fetch-leaves-get-or-head-without-a-body-to-a-public-host-on-the-schemes-default-port)
   lists them. They need nothing outside the request, so they run first and refuse cheaply.
3. **Retry-After.** A request to an origin that asked for a pause, with `Retry-After` on a `429` or `503`, is
   refused with `429`: see [robots.txt](robots-txt.md#crawl-delay). It comes before robots.txt and the signature, so
   a paused origin gets no robots.txt fetch and costs no call to the signing key. With a
   [pacing store](../reference/config.md#pacing_store), this and the Crawl-delay check ask Redis, and a request
   crawl-signer can't ask about is refused as `503 pacing`.
4. **robots.txt.** From the cache, or fetched through Envoy: see [robots.txt](robots-txt.md).
5. **Signature.** From the cache, or from the signing key: see [Signatures](signatures.md).
6. **Crawl-delay.** A request that comes sooner than the origin's `Crawl-delay` after the last one sent, or after
   crawl-signer started, is refused with `429`: see [robots.txt](robots-txt.md#crawl-delay). It's the last check, so
   only a request that goes out counts.
7. **Headers.** crawl-signer tells Envoy which identity headers to set, and leaves the others as the caller sent
   them. The route stays as Envoy chose it; the route config removes the scheme header, the caller's private headers
   and the headers Envoy added itself.

crawl-signer's own robots.txt fetches, which arrive on Envoy's
[internal listener](../reference/envoy-interface.md#the-internal-listener), skip steps 3, 4 and 6; the rest apply to
them.

Envoy's dynamic forward proxy then resolves the name, opens the connection (TLS, with the origin's certificate
checked, for https) and sends the request. The answer goes back to the caller unchanged.

Any step that refuses ends the request with an immediate answer from Envoy; the origin sees nothing. Every outcome is
recorded in Envoy's [dynamic metadata](../reference/envoy-interface.md#dynamic-metadata) for the access log, and
counted in [`crawl_signer_requests_total`](../reference/metrics.md).

## Why an external processor

Envoy already does the hard parts of a forward proxy: DNS, connection pooling, TLS to arbitrary origins, timeouts,
limits. crawl-signer adds only the decision and the identity, and holds no connection to an origin. A bug in it
can refuse requests, but it can't corrupt a response, and Envoy refuses everything when crawl-signer is down.

The price is one gRPC round trip over a Unix socket per request, and Envoy's configuration becoming part of what the
[guarantees](../reference/guarantees.md) rely on: [Deploy with Envoy](../guides/deploy-with-envoy.md) says which
parts.
