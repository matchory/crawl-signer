# Limitations

What crawl-signer doesn't do, and what to do about it.

## Rates and crawl delay

crawl-signer paces requests to an origin only by its `Crawl-delay`, capped at
[`max_crawl_delay_seconds`](../reference/config.md#max_crawl_delay_seconds), and by the `Retry-After` of a `429` or
`503`. A request that comes too soon is refused with `429` and a `Retry-After`, not held back. Your crawlers'
scheduler retries it. An origin without either gets no limit, and neither does the gateway overall.

Without a [pacing store](../reference/config.md#pacing_store), the pacing is per crawl-signer instance, and so is
its [state file](../reference/config.md#state_file). Two instances in front of the same origins then let through two
requests per delay, and one doesn't know the pause another was asked for. Envoy can't send a request's `ext_proc`
call to an instance chosen by the request's origin. So either make one instance answer for each origin, or have the
instances share their pacing:

- One gateway, one crawl-signer: the simplest answer. Envoy refuses requests for the moment crawl-signer restarts.
- Several gateways, each with its own crawl-signer, and an Envoy in front that sends each origin to one of them by a
  hash of its host: [Run several gateways](../guides/run-several-gateways.md). One gateway can then stop without
  stopping the crawl; its origins move to the others, which start their pacing empty.
- Several gateways that share a pacing store in Redis: [Share pacing between
  gateways](../guides/share-pacing-between-gateways.md). Any gateway can take any request, and one that stops costs
  no pacing. Redis is then on the path of every request: while it doesn't answer, requests are refused as
  `503 pacing`.

One gateway answers several thousand requests per second on a laptop: [Load test](../testing.md#load-test) has the
numbers and how they were measured.

To limit rates beyond what sites ask, keep them in your crawlers' scheduler, or add Envoy's
[local rate limit](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/local_rate_limit_filter)
filter.

## Resolved addresses

crawl-signer refuses internal addresses written in the URL, but sees names, not the addresses they resolve to. A
hostname that resolves to `10.0.0.1` passes it. Stop Envoy from connecting to internal ranges with the host's
firewall: [Deploy with Envoy](../guides/deploy-with-envoy.md#3-restrict-what-envoy-can-reach).

## Methods and protocols

Only `GET` and `HEAD` without a body, over HTTP/1.1 from the caller and to the origin. No `CONNECT`, so a caller can't
open a tunnel, and no WebSockets.

## HTTPS URLs and browsers

crawl-signer has to see a request to sign it. A client that sends an `http://` URL to a proxy sends the request itself,
which the gateway signs and fetches over https. A client that sends an `https://` URL opens a `CONNECT` tunnel instead,
and speaks TLS to the origin through it: the gateway sees only the hostname, and refuses the tunnel. Signing inside it
would mean decrypting it, with certificates minted for every site by a CA your clients trust. Envoy can't mint them,
and a CA key on the gateway host would be a bigger risk than everything else crawl-signer guards against, so
crawl-signer doesn't.

| Client | Works |
| --- | --- |
| `curl`, `wget` | Yes, with `http://` URLs: `curl --proxy http://gateway:3128 http://example.com/` |
| Python `requests`, `httpx`, `aiohttp` | Yes, with `http://` URLs and the gateway as the `http` proxy |
| Scrapy | Yes, with `http://` URLs and the gateway in `request.meta["proxy"]` or `http_proxy` |
| Go `net/http` | Yes, with `http://` URLs and the gateway as the proxy |
| Any client, with `https://` URLs | No: the client opens a `CONNECT` tunnel, refused as `method` |
| Headless browsers (Playwright, Puppeteer, Selenium) | No: pages load `https://` resources, which a browser always tunnels |

Rewrite `https://` to `http://` before a URL reaches your HTTP client; the gateway still fetches it over https. For
a client that can't use a proxy, or must be given an `https://` URL, the gateway can take the origin's name with a
suffix instead: [Take requests by hostname suffix](../guides/take-requests-by-hostname-suffix.md). To
fetch an origin over plain http, set the [scheme header](../reference/config.md#scheme_header) to `http`.

## Replay

By default a Web Bot Auth signature covers the host, not the path, and has no nonce. Whoever sees a signed request,
such as the origin, can send other requests to the same host with it until it expires, at most 60 seconds later.
Those come from their own address, not the gateway's.

[`signature_components`](../reference/config.md#signature_components) ties a signature to one URL, and
[`signature_nonce`](../reference/config.md#signature_nonce) lets a verifier refuse it a second time. Each request is
then signed on its own: with a Transit key that is a call per request, and one failed call refuses every request as
`503 signing` for a second or more, where a cached signature would have been sent until it expired.

## robots.txt changes

A change to an origin's robots.txt applies when the cached copy expires: after its `max-age`, at most 24 hours.
crawl-signer doesn't learn of a change sooner by itself. When you know of one, you can have it
[fetch the file again](../reference/config.md#refresh-robotstxt).

## Configuration and keys

crawl-signer reads its configuration at startup. A [reload](../reference/config.md#reload) reads `signing_key`,
`published_keys`, the `Signature-Agent` forms, `signature_components` and `signature_nonce` again, so a key rotation
or a change to what signatures cover needs no restart; every other setting does. Two instances behind one Envoy
cluster avoid that if they share a [pacing store](../reference/config.md#pacing_store). Without one, each would pace
the same origins on its own, which breaks Crawl-delay (E6).

A reload happens on `SIGHUP`, or by itself when a file changes if you set
[`reload_interval_seconds`](../reference/config.md#reload_interval_seconds). It can't change a key held in an
environment variable: a running process keeps the environment it was started with.

## Restarts

A restart costs more than the moment it takes. Whatever you configure:

- Envoy refuses requests with `500` while crawl-signer is down, well under a second.
- A request whose origin hasn't answered 10 seconds after crawl-signer was told to stop gets a `500`, though the
  origin received it.

Without [`state_file`](../reference/config.md#state_file), everything crawl-signer knows about origins is in memory
and lost:

- Each origin's last request is forgotten, so crawl-signer takes it to have been at the restart. A request to an
  origin with a `Crawl-delay` is refused with `429 crawl-delay` until that delay has passed since the restart, 60
  seconds at most by default. So is a `/robots.txt` request to an origin whose robots.txt crawl-signer hasn't
  fetched yet, for those 60 seconds: its delay isn't known.
- Each origin's `Retry-After` hold is forgotten. A request to it is no longer refused for the pause it asked for.
- Every robots.txt is fetched again, at most 256 at a time. While a crawl of many origins waits for them, requests
  are refused as `503 robots-unavailable`; `crawl_signer_robots_fetches_in_flight` shows when that is over.

With `state_file`, crawl-signer restores holds and pacing from it, and robots.txt copies from the file beside it.
How much of that it restores depends on how the last run ended:

- After a clean stop, on `SIGTERM` or `SIGINT` with a shutdown write that succeeded, all three are as they were.
  Pacing continues where it stopped. An origin whose robots.txt copy wasn't restored has no known delay, so its
  `/robots.txt` request waits the cap from its last request.
- A clean snapshot written `max_crawl_delay_seconds` or more before the start restores no pacing. It can predate a
  run without the file, whose requests it doesn't hold. The startup log says
  `pacing="older than max_crawl_delay_seconds"`. A run without the file that stopped less than that before the start
  is just as unknown, and the snapshot before it is restored: an origin that run sent a request to can get the next
  one before its delay has passed. Don't run crawl-signer without `state_file` between two runs with it.
- After a crash, a `SIGKILL` or a power loss, holds recorded in the last 10 seconds before it are lost. So are
  robots.txt copies fetched in the last 70 seconds, which are fetched again. Pacing isn't restored: every origin
  waits its `Crawl-delay` from the start, as without the file. The same applies when crawl-signer stops on an error of
  its own, such as a listener that fails.
- crawl-signer replaces the file with a snapshot that isn't clean as soon as it starts. If the start then fails, for
  example because the signing key can't be read or Transit doesn't answer, the clean snapshot is already gone. The
  next start restores holds and copies, but not pacing. A supervisor that restarts crawl-signer until Transit
  answers therefore ends with the pacing of a start without the file.
- A clean snapshot written under a lower
  [`max_crawl_delay_seconds`](../reference/config.md#max_crawl_delay_seconds) restores the last requests it holds.
  An origin absent from it still waits its delay from the start. The lower cap forgot every origin whose last request
  was older than that cap, and such a request can be within the new one. The startup log then says
  `pacing="written under a lower max_crawl_delay_seconds"`; after a crash it says `pacing="crash snapshot"`.

A restored robots.txt copy is used as it would have been without the restart: fresh for up to 24 hours after its
fetch, and stale, while a refetch runs, while it is at most 30 days old
([C1](../reference/guarantees.md#c1-a-path-robotstxt-disallows-is-not-fetched)). The file holds the rules as parsed,
not the robots.txt itself. A new parser must not be overruled for up to 30 days by what an old one made, so copies
from another crawl-signer version, or for another `robots_agent`, are dropped: an upgrade fetches every robots.txt
once. A build from source reports version `dev` whatever its commit, so its copies survive a rebuild, a changed
parser included.

The file can't tell that the wall clock jumped forward while crawl-signer was stopped. The restored last requests
then look older than they are, and an origin's next request can go out before its delay has passed. Holds end
early the same way. A clock that went backwards does less harm. If the file was written later than the start, each
robots.txt copy's times move back by as much, but the time crawl-signer was stopped can't be told apart from the step
back, so a copy can count as fresh for up to that long beyond its 24 hours. A last request in the future is taken as
now, and a hold still ends at most `max_retry_after_seconds` after the start.

Restart when your crawlers are quiet, and have them retry `429`, `500` and `503`.

## The key directory

The directory crawl-signer serves with [`directory_listen`](../reference/config.md#directory_listen) lists the key it
signs with and the [`published_keys`](../reference/config.md#published_keys), and each of them signs it. A key it has
no private part or Transit version for can't be listed: serve the directory from your site for that
([Become a verified bot](../guides/become-a-verified-bot.md#serve-it-yourself)). The JSON Web Keys carry no validity
period; a key is listed while it is configured.

## The Signature-Agent form

`Signature-Agent` has [two forms](signatures.md#the-signature-agent-form). A request carries only one, and a verifier
need not accept both. crawl-signer can't tell which verifier an origin uses. An origin behind a verifier of the other
form fails every signature until you list it in
[`signature_agent_form_by_host`](../reference/config.md#signature_agent_form_by_host) and reload.

## Signature components

Signatures cover `@authority` and `signature-agent`, which is what Web Bot Auth requires, and any of `@method`,
`@path`, `@query` and `@target-uri` you [add](../reference/config.md#signature_components). crawl-signer can't cover
`@query-param`, which names one parameter per component, or a header. `@query` and `@target-uri` cover the whole
query.
