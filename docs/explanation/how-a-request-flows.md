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
    Note over S: 1. caller<br/>2. scheme<br/>3. rules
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
    S-->>E: continue: set identity headers, remove the rest
    E->>O: GET https://example.com/page
    O-->>E: 200
    E->>S: response headers (ext_proc)
    Note over S: 8. cooldown
    S-->>E: continue
    E-->>C: 200
```

1. **Caller.** crawl-signer notes who is asking: `internal` for a request on Envoy's
   [internal listener](../reference/envoy-interface.md#the-internal-listener), the Tailscale node with
   [`tailscale_whois`](../reference/config.md#tailscale_whois), otherwise `unknown`. This is only recorded, never
   decides anything.
2. **Scheme.** https, unless the [scheme header](../reference/config.md#scheme_header) says `http`. Envoy has
   already chosen the route by the same header, so crawl-signer checks and signs for the scheme the request goes out
   over. Callers send `http://` URLs either way: an
   `https://` URL would make the client open a `CONNECT` tunnel, which hides the request from the gateway and is
   refused.
3. **Rules.** The method, body, port and target, as the
   [security model](../../SECURITY.md#g2-only-a-get-or-head-without-a-body-to-a-hostname-or-a-public-address-on-the-schemes-default-port)
   lists them. They need nothing outside the request, so they run first and refuse cheaply.
4. **robots.txt.** From the cache, or fetched through Envoy: see [robots.txt](robots-txt.md). crawl-signer's own
   fetches skip this step; the rest apply to them.
5. **Signature.** From the cache, or from the signing key: see [Signatures](signatures.md).
6. **Crawl-delay.** A request that comes sooner than the origin's `Crawl-delay` after the last one sent is refused
   with `429`: see [robots.txt](robots-txt.md#crawl-delay). It's the last check, so only a request that goes out
   counts. crawl-signer's own fetches skip it.
7. **Headers.** crawl-signer tells Envoy which headers to set and which to remove. The route stays as Envoy chose
   it; Envoy's route config removes the headers Envoy added itself.

   Envoy's dynamic forward proxy then resolves the name, opens the connection (TLS, with the origin's certificate
   checked, for https) and sends the request.

8. **Cooldown.** crawl-signer sees the origin's response headers. When the origin denied the crawler, with `401`,
   `402`, `403`, `451` or a challenge page, it adds a [cooldown](../reference/envoy-interface.md#cooldowns) for the
   origin's domain, and a `robots` refusal carries one for the disallowed path. The caller is to send nothing there,
   through any route, for 14 to 28 days. Nothing else about the answer changes, and a cooldown crawl-signer can't
   scope leaves it as it is.

Any step that refuses ends the request with an immediate answer from Envoy; the origin sees nothing. Every outcome is
recorded in Envoy's [dynamic metadata](../reference/envoy-interface.md#dynamic-metadata) for the access log, and
counted in [`crawl_signer_requests_total`](../reference/metrics.md).

## Why an external processor

Envoy already does the hard parts of a forward proxy: DNS, connection pooling, TLS to arbitrary origins, timeouts,
limits. crawl-signer adds only the decision and the identity, and holds no connection to an origin. A bug in it
can refuse requests, but it can't corrupt a response, and Envoy refuses everything when crawl-signer is down.

The price is one gRPC round trip over a Unix socket per request, and Envoy's configuration becoming part of the
security model: [Deploy with Envoy](../guides/deploy-with-envoy.md) says which parts.
