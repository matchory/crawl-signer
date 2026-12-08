# Share pacing between gateways

At the end, two or more gateways keep their `Retry-After` holds and `Crawl-delay` slots in one Redis. Any gateway can
take any request, an origin's delay holds across all of them, and a gateway that stops or restarts costs no pacing.

You need:

- each gateway deployed as [Deploy with Envoy](deploy-with-envoy.md) describes;
- a Redis that every gateway reaches with a round trip of a few milliseconds at most. The end-to-end test runs Redis
  8.12.

Every request asks Redis once whether its origin is held, and a request to an origin with a `Crawl-delay` asks a
second time to take its slot. While Redis doesn't answer, the gateways refuse requests as
[`503 pacing`](../reference/refusals.md#reasons). Run Redis where it is as available as the gateways themselves.

## 1. Run Redis

Choose what a Redis restart may cost:

- **No persistence**, `save ""` and `appendonly no`: a restart loses every key. crawl-signer finds that out within a
  second and makes every origin wait its delay from then, as after a restart of a gateway without a state file. The
  pauses origins asked for are lost.
- **Every write on disk**, `appendonly yes` and `appendfsync always`: a restart keeps every key. Each write waits for
  the disk.

Set `maxmemory-policy noeviction`. Every key crawl-signer writes but one expires, and a `volatile-*` policy, the
default on several managed Redis services, evicts such keys under memory pressure: a hold or slot would then vanish
without crawl-signer noticing. With `noeviction`, a full Redis refuses writes, and requests are refused as `pacing`
until it has room.

Don't use `appendfsync everysec`, Redis's default with `appendonly yes`. A crash then loses up to the last second of
writes but keeps the rest. crawl-signer can't tell that apart from a Redis that lost nothing, so an origin whose slot
was lost can get its next request too soon. A replica promoted after a failover has the same problem, which is why
crawl-signer takes one address and no replicas (environment property [E9](../reference/guarantees.md#environment-properties)).

Let only the gateways reach Redis, and only with a user of their own whose keys start with crawl-signer's prefix. In
`redis.conf`, or with `ACL SETUSER`:

```text
user default off
user crawl-signer on >a-long-random-password resetchannels ~crawl-signer:* +hello +evalsha +eval +pttl +set +get
```

These are all the commands crawl-signer sends. Anyone who can write those keys can lift a pause or a delay
([E8](../reference/guarantees.md#environment-properties)). Turn on TLS in Redis if the gateways reach it over a network
you don't control.

## 2. Point each gateway at it

Give every gateway's crawl-signer the same [`pacing_store`](../reference/config.md#pacing_store), and restart it:

```json
"pacing_store": {
  "redis": {
    "address": "redis.example.internal:6379",
    "tls": true,
    "username": "crawl-signer",
    "password": {"filename": "/run/credentials/crawl-signer.service/redis-password"}
  }
}
```

Keep these the same on every gateway too: [`signing_key`](../reference/config.md#signing_key),
[`robots_agent`](../reference/config.md#robots_agent),
[`max_crawl_delay_seconds`](../reference/config.md#max_crawl_delay_seconds) and
[`max_retry_after_seconds`](../reference/config.md#max_retry_after_seconds). A gateway with a lower cap would apply
a shorter delay or hold to the slots it takes.

With a [`state_file`](../reference/config.md#state_file), a gateway now keeps only its robots.txt copies there. Each
gateway still fetches and caches robots.txt on its own. The first start with a pacing store hands the holds in the
state file on to Redis, but not the last requests: switch when the crawl has been quiet for
`max_crawl_delay_seconds`, or the first request to an origin can come sooner than its delay.

## 3. Send requests to any gateway

Put the gateways behind whatever spreads the requests: your callers' own choice, DNS, or an Envoy in front with any
load balancing. The front Envoy of [Run several gateways](run-several-gateways.md) works unchanged; it no longer has
to send an origin to one gateway. Let only that front, or your callers, connect to each gateway, as step 1 of that
guide describes.

## Check it

Each crawl-signer logs at startup:

```text
level=INFO msg="holds and pacing are kept in Redis" address=redis.example.internal:6379 key_prefix=crawl-signer:
```

Send two requests to an origin with a `Crawl-delay`, each through another gateway. The second is refused:

```console
$ curl -sS -o /dev/null -w '%{http_code} %header{x-crawl-gateway-refusal}\n' --proxy http://gateway-1:3128 http://example.com/
200
$ curl -sS -o /dev/null -w '%{http_code} %header{x-crawl-gateway-refusal}\n' --proxy http://gateway-2:3128 http://example.com/
429 crawl-delay
```

The first request after a gateway or Redis started can be refused as `crawl-delay` too: the start-time rule makes it
wait the origin's delay.

Alert on `crawl_signer_pacing_store_errors_total` and on `crawl_signer_requests_total{verdict="pacing"}`
([Metrics](../reference/metrics.md)). When requests are refused as `pacing`, the log says why at
`pacing store failed`.
