# Refusals

A request the gateway doesn't let through gets an answer with an empty body, a status, and a header that names the
reason. Match on the header, not on the status: several reasons share one.

```text
HTTP/1.1 403 Forbidden
x-crawl-gateway-refusal: robots
```

The header is [`refusal_header`](config.md#refusal_header), `X-Crawl-Gateway-Refusal` by default. An answer without
it came from the origin or from Envoy, not from crawl-signer.

## Reasons

| Reason | Status | When | What the caller can do |
| --- | --- | --- | --- |
| `method` | 405 | The method isn't `GET` or `HEAD` | Nothing: the gateway only fetches |
| `body` | 413 | The request has `Transfer-Encoding`, `Content-Length` other than `0`, or a body after its headers | Send it without a body |
| `scheme` | 403 | The scheme header isn't exactly one `http` or `https` | Send [`scheme_header`](config.md#scheme_header) once, as `http` or `https`, or leave it out |
| `port` | 403 | The port isn't the scheme's default: 443 for https, 80 for http | Nothing: other ports aren't fetched |
| `target` | 403 | The authority is malformed, has user information or an IPv6 zone, or names `localhost` or an internal address; or the path has a byte outside visible ASCII | Nothing: drop the URL |
| `robots` | 403 | robots.txt disallows the path | Nothing, until the origin changes its robots.txt: drop the URL |
| `robots-unavailable` | 503 | robots.txt can't be fetched, or wasn't within 10 seconds, and no usable copy is cached | Send it again later |
| `crawl-delay` | 429 | The last request let through to the origin, or crawl-signer's start, was less than its `Crawl-delay` ago | Send it again after `Retry-After` seconds |
| `retry-after` | 429 | The origin answered `429` or `503` with a `Retry-After` that hasn't passed | Send it again after `Retry-After` seconds |
| `signing` | 503 | The signing key gave no signature and none is cached | Send it again later; the operator checks the key |
| `pacing` | 503 | The [pacing store](config.md#pacing_store) didn't answer in time, or crawl-signer hasn't reached it since it started | Send it again after `Retry-After` seconds; the operator checks the store |

A `crawl-delay` or `retry-after` refusal also has a `Retry-After` header with the seconds left. A `pacing` refusal
has `Retry-After: 1`.

`retry-after` is checked before robots.txt, so it wins over `robots` and `robots-unavailable`. So is `pacing` when
the store fails at that check.
[C3](guarantees.md#c3-only-a-fetch-leaves-get-or-head-without-a-body-to-a-public-host-on-the-schemes-default-port)
lists exactly which addresses count as internal.

## Answers that aren't refusals

| The caller gets | From | Meaning |
| --- | --- | --- |
| `500` without the refusal header | Envoy | crawl-signer didn't answer, so Envoy sent nothing |
| `503` without the refusal header | Envoy | Envoy couldn't connect to the origin |
| Any status without the refusal header | the origin | The origin's own answer, a `429` or `503` included |

[Troubleshoot](../guides/troubleshoot.md) starts from each of these. The reason is also the `verdict` in Envoy's
[dynamic metadata](envoy-interface.md#dynamic-metadata) and the label of
[`crawl_signer_requests_total`](metrics.md).

Within a major version, each reason keeps its status; a release may add a reason.
[Compatibility](compatibility.md) has the details.
