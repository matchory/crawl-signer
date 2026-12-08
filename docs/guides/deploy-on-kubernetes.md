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

- A Deployment of one pod. Both containers run as the same unprivileged user and share two in-memory volumes for their
  sockets. Each can open the other's socket, and nothing outside the pod can.
- A PersistentVolumeClaim for crawl-signer's [state file](../reference/config.md#state_file), which needs a default
  StorageClass in the cluster.
- A Service, `crawl-gateway.crawl-gateway.svc`, on port 3128.
- A network policy that lets in only pods of the namespace with the label `crawl-gateway/caller: "true"`.
- A network policy that lets the pod reach the cluster's DNS and public addresses on ports 80 and 443.

The shared sockets and the two policies provide what the guarantees assume of the environment:
[E2, E5 and E3](../reference/guarantees.md#environment-properties).

For a Transit key, add an egress rule for your OpenBao or Vault to the second policy. Its address is a private one,
which the policy otherwise keeps the pod from.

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

It prints `Envoy's static configuration has everything crawl-signer relies on`.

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
  crawl-signers would each pace the same origins. A rollout or a node failure refuses requests until the new pod is
  ready. A rollout stops the old pod before the new one starts, so the new one restores its pacing from the
  [state file](../explanation/limitations.md#restarts). After a node failure, the new pod restores the holds and
  robots.txt copies from the last periodic write, but the pacing starts again. It can only start once the volume is
  detached from the failed node: with a `ReadWriteOnce` claim, Kubernetes waits about 6 minutes for that and reports
  a `Multi-Attach error` meanwhile, or until you delete the old pod with `--force` or taint the node
  `node.kubernetes.io/out-of-service`. Don't swap the claim for an
  `emptyDir`: that is gone with the pod, so every rollout would start the pacing again and forget the pauses. For more
  than one pod, give each its own Deployment and Service and put [a front Envoy](run-several-gateways.md) before them.
- **A new key needs a new pod, unless crawl-signer reloads by itself.** The image has no shell to send `SIGHUP`
  from. Either restart after you change the Secret, with
  `kubectl -n crawl-gateway rollout restart deployment/crawl-gateway`, or add `"reload_interval_seconds": 30` to the
  ConfigMap. With [that setting](../reference/config.md#reload_interval_seconds), crawl-signer
  [reloads](../reference/config.md#reload) its keys a minute or two after you change the Secret, and the pod keeps
  running. Its log then shows `crawl-signer reloaded its keys and Signature-Agent forms`.
- **A mistake in the ConfigMap restarts the pod.** The probes read the configuration file, so they fail once it no
  longer parses, and the restarted container can't start with it either. To keep the pod running until you fix
  the file, make both probes ask the socket instead:
  `["/crawl-signer", "-healthcheck", "-socket", "/run/crawl-signer/grpc.sock"]`.
- **The policies filter the pod, not Envoy's user.** The same rules apply to crawl-signer's container, which needs no
  network access of its own unless it uses Transit.
- **Requests leave from your nodes' addresses,** shared with everything else the cluster sends. Some verifiers ask for
  addresses only your bot uses; Cloudflare's verified bot policy does. For those, give the gateway an egress gateway
  or a node pool of its own.
- **The policies don't name IPv4-mapped IPv6 addresses,** which Kubernetes doesn't accept in a policy. crawl-signer
  refuses them when written in a URL, and no network delivers them.
