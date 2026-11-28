# Envoy interface

crawl-signer is an Envoy [`ext_proc`](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
server. This page lists what it expects from Envoy and what it answers. [`examples/envoy.yaml`](../../examples/envoy.yaml)
is a configuration that meets every requirement; the end-to-end test runs it unchanged.

## What Envoy must send

| Setting | Value | Why |
| --- | --- | --- |
| `processing_mode.request_header_mode` | `SEND` | The verdict is made on the request headers |
| `processing_mode.response_header_mode` | `SEND` | The [cooldown](#a-response) after an origin's denial is made on the response headers |
| other `processing_mode` fields | `SKIP` or `NONE` | crawl-signer answers other phases with "continue", so sending them only costs time |
| `request_attributes` | `source.address`, `xds.listener_metadata.filter_metadata["crawl"]["internal"]` | The caller's address, for [`tailscale_whois`](config.md#tailscale_whois), and the [internal listener's](#the-internal-listener) mark as a bool |
| `failure_mode_allow` | `false` | Without it, a request crawl-signer doesn't answer leaves unchecked and unsigned |
| `metadata_options.receiving_namespaces.untyped` | `[crawl]` | Lets the [dynamic metadata](#dynamic-metadata) reach the access log |
| `message_timeout` | at least `13s` | crawl-signer can wait 10 seconds for robots.txt and 2 for a signature |
| `mutation_rules.allow_envoy` | `true` | crawl-signer removes `x-envoy-*` headers a caller sends |

The filter must come before the dynamic forward proxy and the router, and the gRPC cluster must use HTTP/2.

## Request headers crawl-signer reads

| Header | Meaning |
| --- | --- |
| `:method`, `:authority`, `:path` | The request. A caller sends an absolute-form `http://` URL; `:authority` is its host and port |
| [`scheme_header`](config.md#scheme_header) | `http` or `https`, exactly. Absent, the request goes out over https. Any other value, or the header twice, is refused. Envoy's route must choose the plain-http cluster by the same header, before crawl-signer runs |
| `Transfer-Encoding`, `Content-Length` | A request body is refused |

## What crawl-signer answers

### A request it lets through

The request continues, with these changes:

| Header | Change |
| --- | --- |
| `User-Agent` | set to [`user_agent`](config.md#user_agent) |
| `From` | set to [`from`](config.md#from), if configured |
| `Signature-Agent`, `Signature-Input`, `Signature` | set to a signature for the request's authority |
| `Accept`, `Accept-Encoding`, `Accept-Language`, `If-Modified-Since`, `If-None-Match`, `Range` | kept |
| `Host`, `X-Forwarded-Proto` | kept: Envoy ignores a removal of `Host`, and matches no route without `X-Forwarded-Proto` should a filter clear the route cache |
| every other header, the scheme header and tracing headers (`traceparent`, `tracestate`, `baggage`, `sentry-trace`) among them | removed |

crawl-signer leaves the route cache alone: it sets no header a route matches, and a route chosen again would miss the
headers it removed. Envoy's route must remove `X-Forwarded-Proto` and the headers Envoy adds itself, so the origin
doesn't see them: `request_headers_to_remove` in the example.

### A request it refuses

An immediate response with an empty body, the status below, the header [`refusal_header`](config.md#refusal_header)
set to the reason, and the response code details `crawl_gateway_<reason>`. A
`crawl-delay` refusal also has `Retry-After`, and a `robots` refusal a path-scoped
[cooldown](#cooldowns).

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
| `signing` | 503 | The signing key gave no signature and none is cached |

The [security model](../../SECURITY.md#g2-only-a-get-or-head-without-a-body-to-a-hostname-or-a-public-address-on-the-schemes-default-port)
lists exactly which addresses count as internal. When crawl-signer itself doesn't answer, Envoy answers `500`
without the refusal header.

### A response

For a caller's request it let through, crawl-signer sees the origin's response headers. When the origin denies the
crawler, it adds a domain-scoped [cooldown](#cooldowns): on a `401`, `402`, `403` or `451`, and on a challenge page,
`cf-mitigated: challenge`, whatever its status. Every other response, and every response to crawl-signer's own
robots.txt fetches, continues unchanged.

When crawl-signer can't name the cooldown's domain, the response continues unchanged too: the origin has answered,
and crawl-signer never turns that into an error. Envoy's `failure_mode_allow: false` still applies to the response:
if crawl-signer doesn't answer at all, Envoy answers `500`.

Envoy's route must remove the refusal header and `Egress-Cooldown` from the origin's responses
(`response_headers_to_remove` in the example), so an origin can't forge either. Envoy applies that before crawl-signer
sees the response, and not to crawl-signer's own refusals.

## Cooldowns

A cooldown asks the caller to send nothing in its scope, by any route, until it ends:

```text
Egress-Cooldown: until=2030-01-16T03:04:05Z; scope=domain; domain=example.com
Egress-Cooldown: until=2030-01-16T03:04:05Z; scope=path; host=www.example.com; path=/private
```

- `until` is an RFC 3339 time in UTC, between 14 and 28 days after the denial, drawn at random for each one.
- `scope=domain` covers `domain`: the registrable domain of the request's host, by the
  [`public_suffix_list`](config.md#public_suffix_list), private section included: where `storage.example.net` is a
  private suffix, `bucket.storage.example.net` is a domain of its own. When the host is itself a public suffix, as
  with path-style storage URLs, `domain` is the host and the first path segment, `storage.example.net/bucket`; with
  no first segment there is no cooldown. An address
  literal is its own domain.
- `scope=path` covers the paths on `host` that start with `path`: the robots.txt rule that disallowed the request. A
  rule with `*` or `$` is no prefix, so it gives a domain-scoped cooldown instead.
- A `robots-unavailable` refusal gives no cooldown: it says nothing about what the origin wants.

`;`, `,`, `"`, `\`, spaces, control characters and bytes outside ASCII in `domain` and `path` are percent-encoded.

## Dynamic metadata

Every answer carries dynamic metadata in the namespace `crawl`, for the access log
(`%DYNAMIC_METADATA(crawl:verdict)%`):

| Key | Value |
| --- | --- |
| `verdict` | `ok`, or the refusal's reason |
| `robots` | `allowed`, `disallowed`, `unavailable` or `skipped`; absent when the request was refused before robots.txt |
| `caller` | `internal` for crawl-signer's own fetches; with [`tailscale_whois`](config.md#tailscale_whois), the node's name; otherwise `unknown` |
| `caller_tags` | the node's Tailscale tags, or an empty list |
| `keyid` | the signing key's `keyid` |
| `cooldown_until` | the [cooldown's](#cooldowns) `until`, as `2030-01-16T03:04:05Z`; only with a cooldown |
| `cooldown_scope` | `domain` or `path`; only with a cooldown |
| `cooldown_domain` | the cooldown's domain; for path scope, the domain of its host; only with a cooldown |
| `cooldown_path` | the path prefix of a path-scoped cooldown, empty for domain scope; only with a cooldown |

The cooldown of an origin's denial is set on the response, after the other keys were set on the request; Envoy merges
both into the access log's line.

## The internal listener

crawl-signer fetches robots.txt by sending `GET http://<host>/robots.txt` in absolute form to
[`envoy_socket`](config.md#envoy_socket), with the [scheme header](config.md#scheme_header) set to `http` for a
plain-http origin and left out otherwise. Envoy handles it like any request, so it is signed and leaves from the same
addresses; the listener's route must send a request without the header over https. crawl-signer follows up to 5
redirects itself, and takes a response with the refusal header as Envoy's refusal, not the origin's answer.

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
