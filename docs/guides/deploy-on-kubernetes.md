# Deploy on Kubernetes

At the end, the gateway runs as one pod, with Envoy and crawl-signer as its two containers, reachable by the pods
you label as callers and able to connect only to public addresses.

You need a cluster whose network plugin enforces `NetworkPolicy`, `kubectl`, and an Ed25519 key in `key.pem`
([Choose a signing key](choose-a-signing-key.md#a-private-key)). The files are in
[`examples/`](../../examples/).

> [!WARNING]
> Two network policies stand in for the host firewall and the listener restrictions of
> [Deploy with Envoy](deploy-with-envoy.md). A network plugin that doesn't enforce `NetworkPolicy` accepts them and
> does nothing: [step 4](#4-check-the-network-policies) tells you which kind you have.

## 1. Create the namespace, the key and Envoy's configuration

```bash
kubectl create namespace crawl-gateway
kubectl -n crawl-gateway create secret generic crawl-signer-key --from-file=key.pem
sed 's/address: 127.0.0.1, port_value: 3128/address: 0.0.0.0, port_value: 3128/' envoy.yaml |
  kubectl -n crawl-gateway create configmap envoy --from-file=envoy.yaml=/dev/stdin
```

`examples/envoy.yaml` listens on loopback, which a Service can't reach, so the `sed` makes the `callers` listener
listen on every address of the pod. The network policy of step 2 decides who reaches it.

## 2. Deploy the gateway

Set your bot's identity in the `crawl-signer` ConfigMap of
[`examples/kubernetes.yaml`](../../examples/kubernetes.yaml), as [Configuration](../reference/config.md) describes
each field, then:

```bash
kubectl apply -f kubernetes.yaml
kubectl -n crawl-gateway rollout status deployment/crawl-gateway
```

The file holds:

- A Deployment of one pod. Both containers run as the same unprivileged user and share two in-memory volumes for
  their sockets, so each can open the other's and nothing outside the pod can (E2).
- A Service, `crawl-gateway.crawl-gateway.svc`, on port 3128.
- A network policy that lets in only pods of the namespace with the label `crawl-gateway/caller: "true"` (E5).
- A network policy that lets the pod reach the cluster's DNS and public addresses on ports 80 and 443 (E3).

For a Transit key, add an egress rule for your OpenBao or Vault to the second policy: its address is a private
one, which the policy otherwise keeps the pod from.

## 3. Send a request

Callers are pods in the namespace with the label:

```bash
kubectl -n crawl-gateway run caller --image=curlimages/curl --labels='crawl-gateway/caller=true' \
  --command -- sleep infinity
kubectl -n crawl-gateway exec caller -- \
  curl -sS -o /dev/null -w '%{http_code}\n' --proxy http://crawl-gateway:3128 http://example.com/
kubectl -n crawl-gateway logs deployment/crawl-gateway -c envoy --tail 2
```

It prints `200`, and Envoy's access log shows the request with `"verdict":"ok"`. Then have crawl-signer check the
configuration Envoy runs with:

```bash
kubectl -n crawl-gateway exec deployment/crawl-gateway -c crawl-signer -- \
  /crawl-signer -config /etc/crawl-signer/config.json -check-envoy /run/envoy/admin.sock
```

It prints `Envoy's static configuration meets E1`.

## 4. Check the network policies

A pod without the label must not reach the gateway, and the gateway must not reach an address inside the cluster.
Start a pod without the label and a small web server, which the caller reaches directly:

```bash
kubectl -n crawl-gateway run stranger --image=curlimages/curl --command -- sleep infinity
kubectl -n crawl-gateway run web --image=busybox --port=80 --expose --command -- \
  sh -c 'mkdir /w && echo hello >/w/index.html && httpd -f -p 80 -h /w'
kubectl -n crawl-gateway exec caller -- curl -sS http://web/
```

It prints `hello`. Now the two checks:

```bash
kubectl -n crawl-gateway exec stranger -- \
  curl -sS --max-time 5 --proxy http://crawl-gateway:3128 http://example.com/
kubectl -n crawl-gateway exec caller -- \
  curl -sS -D - -o /dev/null --proxy http://crawl-gateway:3128 -H 'X-Crawl-Scheme: http' \
  http://web.crawl-gateway.svc.cluster.local/
```

The first fails to connect. The second prints `503` with `x-crawl-gateway-refusal: robots-unavailable`, and Envoy's
access log shows the robots.txt fetch with `"response_flags":"UF"`: the gateway's connection to the web server never
opened. If the first prints a page, or the second prints `200`, your network plugin doesn't enforce the policies,
and the gateway is an open proxy inside your cluster that reaches internal addresses.

Delete `caller`, `stranger`, `web` and the `web` Service when you're done.

## What differs from a host

- **One pod, and a gap when it is replaced.** The Deployment has `replicas: 1` and the `Recreate` strategy: two
  crawl-signers would each pace the same origins (E6). A rollout or a node failure refuses requests until the new
  pod is ready, and forgets the pacing, as any [restart](../explanation/limitations.md#restarts) does. For more
  than one pod, give each its own Deployment and Service and put
  [a front Envoy](run-several-gateways.md) before them.
- **A new key needs a new pod.** The image has no shell to send `SIGHUP` from, so a
  [reload](../reference/config.md#reload) isn't in reach: change the Secret and run
  `kubectl -n crawl-gateway rollout restart deployment/crawl-gateway`.
- **The policies filter the pod, not Envoy's user.** crawl-signer's container is under the same rules, which it
  needs nothing beyond.
- **Requests leave from your nodes' addresses,** shared with everything else the cluster sends. Verifiers that ask
  for addresses only your bot uses, as Cloudflare's verified bot policy does, need an egress gateway or a node
  pool of the gateway's own.
- **The policies don't name IPv4-mapped IPv6 addresses,** which Kubernetes doesn't accept in a policy. crawl-signer
  refuses them when written in a URL, and no network delivers them.
