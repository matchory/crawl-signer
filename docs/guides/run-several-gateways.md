# Run several gateways

At the end, two or more gateways share the crawl behind one address, and one of them can stop without stopping the
crawl. An Envoy in front sends every request for an origin to the same gateway, so each origin still has one
crawl-signer answering for it and its `Crawl-delay` holds (E6).

You need each gateway deployed as [Deploy with Envoy](deploy-with-envoy.md) describes, and a host for the front
Envoy: the callers' own host, or one beside the gateways.

## 1. Open each gateway to the front Envoy only

A gateway from `examples/envoy.yaml` listens on `127.0.0.1:3128`. On each gateway, change the `callers` listener's
address to the one the front Envoy reaches, and let only the front Envoy connect, with the network RBAC filter of
[Let callers on other hosts in](deploy-with-envoy.md#4-let-callers-on-other-hosts-in) and its address as the only
principal. Whoever else can connect to a gateway directly gets past the choice the front Envoy makes, and so past
E6.

Give every gateway the same [`signing_key`](../reference/config.md#signing_key), so your key directory lists one key
whichever gateway a request leaves from. Set [`directory_listen`](../reference/config.md#directory_listen) on one of
them, or on all behind your site.

## 2. Start the front Envoy

Copy [`examples/front-envoy.yaml`](../../examples/front-envoy.yaml) and replace `gateway-1.example.internal` and
`gateway-2.example.internal` in the `gateways` cluster with your gateways; add an endpoint for each further one.

```bash
envoy --mode validate -c /etc/envoy/front-envoy.yaml
```

The file does three things:

- A Lua filter writes the request's host into the header `x-crawl-shard`: lowercase, without a port and without a
  trailing dot. crawl-signer counts `Example.COM`, `example.com:443` and `example.com.` as one origin, so all three
  must reach one gateway.
- The route hashes that header onto the `gateways` cluster with `MAGLEV`, a consistent hash: the same host reaches
  the same gateway, and when a gateway leaves, only its origins move.
- A health check every 2 seconds leaves out a gateway that stops accepting connections.

The gateways' routes remove `x-crawl-shard`, as `examples/envoy.yaml` does. The front Envoy can't: Envoy removes a
route's headers before it computes the hash.

The front Envoy checks and signs nothing, so it needs no crawl-signer. It is the address your callers use now, so
what [E5](../reference/guarantees.md#environment-properties) asks applies to its listener: it listens on
`127.0.0.1:3128` until you restrict who can connect.

## 3. Check it works

Send the same origin twice, and a few others:

```bash
curl -sS -o /dev/null --proxy http://127.0.0.1:3128 http://example.com/
curl -sS -o /dev/null --proxy http://127.0.0.1:3128 http://EXAMPLE.com:443/page
curl -sS -o /dev/null --proxy http://127.0.0.1:3128 http://example.org/
journalctl -u envoy -n 3 -o cat
```

The front Envoy's access log names the gateway that answered each request, as `gateway`. The first two lines name
the same one. Over many hosts, every gateway appears.

## What changes with several gateways

- **Who sent what is in the front Envoy's access log.** A gateway's own log records the front Envoy as its caller.
  Keep both: the front Envoy's has the caller and the gateway, the gateway's has the verdict.
- **An origin's pacing moves with it, and starts empty.** When a gateway stops, the others take its origins without
  knowing when each was last fetched or which pause it asked for, as after a
  [restart](../explanation/limitations.md#restarts): the first request to each goes through. The same happens to
  about one origin in n when you add an nth gateway, and when a stopped gateway comes back.
- **Each gateway has its own robots.txt cache.** An origin's robots.txt is fetched by the gateway that answers for
  it, and again by another after a move.
- **Several front Envoys agree** while they have the same list of gateways and see the same ones as healthy: the
  hash depends on nothing else. You can run one beside each caller. While they disagree, for the seconds one of
  them takes to notice a stopped gateway, an origin can be fetched through two gateways.
- **A request isn't retried through another gateway.** If its gateway stops before answering, the caller gets a
  `503` from the front Envoy and sends it again.
