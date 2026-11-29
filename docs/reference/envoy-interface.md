# Envoy interface

crawl-signer is an Envoy [`ext_proc`](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
server. This page lists what it expects from Envoy and what it answers. [`examples/envoy.yaml`](../../examples/envoy.yaml)
is a configuration that meets every requirement; the end-to-end test runs it unchanged.

## What Envoy must send

| Setting | Value | Why |
| --- | --- | --- |
| `processing_mode.request_header_mode` | `SEND` | The verdict is made on the request headers |
| `processing_mode.response_header_mode` | `SEND` | crawl-signer reads an origin's `Retry-After` on a `429` or `503` |
| other `processing_mode` fields | `SKIP` or `NONE` | crawl-signer answers other phases with "continue", so sending them only costs time |
| `request_attributes` | `source.address`, `xds.listener_metadata.filter_metadata["crawl"]["internal"]` | The caller's address, for [`tailscale_whois`](config.md#tailscale_whois), and the [internal listener's](#the-internal-listener) mark as a bool |
| `failure_mode_allow` | `false` | Without it, a request crawl-signer doesn't answer leaves unchecked and unsigned |
| `metadata_options.receiving_namespaces.untyped` | `[crawl]` | Lets the [dynamic metadata](#dynamic-metadata) reach the access log |
| `message_timeout` | at least `13s` | crawl-signer can wait 10 seconds for robots.txt and 2 for a signature |

The filter must come before the dynamic forward proxy and the router, and the gRPC cluster must use HTTP/2.

## Request headers crawl-signer reads

| Header | Meaning |
| --- | --- |
| `:method`, `:authority`, `:path` | The request. A caller sends an absolute-form `http://` URL; `:authority` is its host and port |
| [`scheme_header`](config.md#scheme_header), `X-Crawl-Scheme` by default | `http` or `https`, exactly. Absent, the request goes out over https. Any other value, or the header twice, is refused. Envoy's route must choose the plain-http cluster by the same header |
| `Transfer-Encoding`, `Content-Length` | A request body is refused |

## What crawl-signer answers

### A request it lets through

The request continues, with these changes:

| Header | Change |
| --- | --- |
| `User-Agent` | set to [`user_agent`](config.md#user_agent) |
| `From` | set to [`from`](config.md#from); removed when none is configured |
| `Signature-Agent`, `Signature-Input`, `Signature` | set to a signature for the request's authority |
| every other header | kept |

crawl-signer leaves every other header to Envoy, and the route cache alone: it sets no header a route matches. Envoy's
route must remove what the origin mustn't see: the scheme header, `X-Forwarded-Proto` and the headers Envoy adds
itself, and the caller's private headers, such as `Cookie`, `Authorization`, forwarding and tracing headers.
`request_headers_to_remove` in the example lists them; add any your callers use.

### A request it refuses

An immediate response with an empty body, the status below, the header [`refusal_header`](config.md#refusal_header)
(`X-Crawl-Gateway-Refusal` by default) set to the reason, and the response code details `crawl_gateway_<reason>`.
A `crawl-delay` or `retry-after` refusal also has `Retry-After`.

| Reason | Status | When |
| --- | --- | --- |
| `method` | 405 | The method isn't `GET` or `HEAD` |
| `body` | 413 | The request has `Transfer-Encoding`, or `Content-Length` other than `0` |
| `scheme` | 403 | The scheme header isn't exactly one `http` or `https` |
| `port` | 403 | The port isn't the scheme's default: 443 for https, 80 for http |
| `target` | 403 | The authority is malformed, has user information or an IPv6 zone, or names `localhost` or an internal address |
| `robots` | 403 | robots.txt disallows the path |
| `robots-unavailable` | 403 | robots.txt can't be fetched and no usable copy is cached |
| `crawl-delay` | 429 | The last request let through to the origin was less than its `Crawl-delay` ago. `Retry-After` gives the seconds left |
| `retry-after` | 429 | The origin answered `429` or `503` with a `Retry-After` that hasn't passed. `Retry-After` gives the seconds left |
| `signing` | 503 | The signing key gave no signature and none is cached |

The [security model](../../SECURITY.md#g2-only-a-get-or-head-without-a-body-to-a-hostname-or-a-public-address-on-the-schemes-default-port)
lists exactly which addresses count as internal. When crawl-signer itself doesn't answer, Envoy answers `500`
without the refusal header.

### A response

crawl-signer answers every response with "continue" and never changes one. For a request it let through, a `429` or
`503` with `Retry-After`, in seconds or as an HTTP date, holds the origin for that long, at most
[`max_retry_after_seconds`](config.md#max_retry_after_seconds): requests to it are refused as `retry-after` until
then. `failure_mode_allow: false` applies to responses as well, so a crawl-signer that doesn't answer at all turns a
response into a `500`. When crawl-signer stops, it waits 10 seconds for the responses still due: a request whose
origin answers later gets a `500`, though the origin received it.

## Dynamic metadata

Every answer carries dynamic metadata in the namespace `crawl`, for the access log
(`%DYNAMIC_METADATA(crawl:verdict)%`):

| Key | Value |
| --- | --- |
| `verdict` | `ok`, or the refusal's reason |
| `robots` | `allowed`, `disallowed`, `unavailable`, `skipped` (crawl-signer's own fetches) or `off` ([`skip_robots_txt`](config.md#skip_robots_txt)); absent when the request was refused before robots.txt |
| `content_signal` | the `Content-Signal` lines of the robots.txt group that applies, as a list; only when it has any |
| `content_usage` | the `Content-Usage` lines (IETF AI preferences draft) of that group, as a list; only when it has any |
| `robots_rule` | the path pattern of the robots.txt rule that disallowed the request, percent-encoded as crawl-signer matches it (`/ü` is `/%C3%BC`); only with `disallowed` |
| `caller` | `internal` for crawl-signer's own fetches; with [`tailscale_whois`](config.md#tailscale_whois), the node's name; otherwise `unknown` |
| `caller_tags` | the node's Tailscale tags, or an empty list |
| `keyid` | the signing key's `keyid` |

## The internal listener

crawl-signer fetches robots.txt by sending `GET http://<host>/robots.txt` in absolute form to
[`envoy_socket`](config.md#envoy_socket), with the scheme header set to `http` for a plain-http origin and left out
otherwise; the listener's route must send a request without it over https. Envoy handles it like any request, so it
is signed and leaves from the same addresses. A response with the refusal header is Envoy's refusal, not the origin's
answer. It follows up to 5 redirects itself.

The listener must carry this metadata, and no other listener may:

```yaml
metadata:
  filter_metadata:
    crawl: { internal: true }
```

For such a request, crawl-signer skips the robots.txt check, which would wait on the fetch in progress. It applies
every other rule. crawl-signer reads the mark from the request attribute
`xds.listener_metadata.filter_metadata["crawl"]["internal"]`, which Envoy evaluates to a bool. It doesn't read
`xds.listener_metadata` itself, which Envoy sends only as a text dump.
