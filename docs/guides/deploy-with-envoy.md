# Deploy with Envoy

At the end, Envoy and crawl-signer run as systemd services on a Linux host, each as its own user. Envoy can reach
only public addresses, and callers on other hosts can use the gateway without making it an open proxy.

You need a Linux host with systemd and nftables, Envoy 1.39 or newer, crawl-signer from a
[verified release](verify-a-release.md), and a signing key: see [Choose a signing key](choose-a-signing-key.md).
[Getting started](../getting-started.md) runs the same parts by hand, if you'd like to try them first.

## 1. Run each as its own user

crawl-signer parses robots.txt files from anywhere and can ask for signatures, so it runs as an unprivileged user
that can do nothing else. Envoy and crawl-signer connect to each other's Unix sockets, so each socket's directory
belongs to the other's group:

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin crawl-signer
useradd --system --no-create-home --shell /usr/sbin/nologin envoy
install -o root -g root -m 0755 crawl-signer_1.3.0_linux_amd64 /usr/local/bin/crawl-signer
```

`/etc/systemd/system/crawl-signer.service`:

```ini
[Unit]
Description=crawl-signer
After=network-online.target
Wants=network-online.target

[Service]
User=crawl-signer
Group=crawl-signer
# /run/crawl-signer is setgid and belongs to Envoy's group, so the socket
# crawl-signer creates in it does too.
RuntimeDirectory=crawl-signer
RuntimeDirectoryMode=2750
ExecStartPre=+/usr/bin/chgrp envoy /run/crawl-signer
# /var/lib/crawl-signer, for the state file: only crawl-signer may write it.
StateDirectory=crawl-signer
StateDirectoryMode=0700
LoadCredential=key.pem:/etc/crawl-signer/key.pem
ExecStart=/usr/local/bin/crawl-signer -config /etc/crawl-signer/config.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=1s
UMask=0007
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictSUIDSGID=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
```

With `LoadCredential`, systemd hands the key to the service at `/run/credentials/crawl-signer.service/key.pem`, and
the file in `/etc` can stay readable by root alone. Point [`private_key`](../reference/config.md#signing_keyprivate_key)
at that path.

With `StateDirectory`, systemd creates `/var/lib/crawl-signer` for crawl-signer's user, mode `0700`, and keeps it
writable under `ProtectSystem=strict`. Set `"state_file": "/var/lib/crawl-signer/state.json"` in the configuration,
so that each origin's pause, pacing and robots.txt copy outlast a restart
([`state_file`](../reference/config.md#state_file)). No other user may write that directory: a file put there in
place of the state file could lift a pause or a robots.txt rule (environment property
[E7](../reference/guarantees.md#environment-properties)).

Envoy's unit mirrors it: `User=envoy`, `Group=envoy`, `RuntimeDirectory=envoy`, `RuntimeDirectoryMode=2750` and
`ExecStartPre=+/usr/bin/chgrp crawl-signer /run/envoy`, so the internal listener's socket belongs to crawl-signer's
group. Envoy creates it with mode `0660` (`mode: 432` in the example).

## 2. Start from the example configuration

Copy [`examples/envoy.yaml`](../../examples/envoy.yaml) to `/etc/envoy/envoy.yaml`. When you change it, keep these
parts, which the [guarantees](../reference/guarantees.md#environment-properties) rely on, as environment property E1:

- the `ext_proc` filter, first, with `failure_mode_allow: false` and the processing mode, attributes and timeouts the
  [Envoy interface](../reference/envoy-interface.md#what-envoy-must-send) lists;
- the routes that choose the cluster by the [scheme header](../reference/config.md#scheme_header);
- the `crawl.internal` metadata on the internal listener, and on no other;
- an access log with the caller's address and the `crawl` metadata, to know who sent what.

If you set [`signature_components`](../reference/config.md#signature_components), don't rewrite the path or the host
after `ext_proc`, with a route's `prefix_rewrite`, `regex_rewrite` or `host_rewrite_literal`, or a filter after it:
the signature covers them as crawl-signer saw them, and the origin would receive others.

Keep the routes' `request_headers_to_remove` as well. It removes the scheme header, `x-forwarded-proto`, Envoy's own
headers and the cookies, credentials and traces your callers must not pass on. crawl-signer removes none of them, so
add any header your callers use that the list doesn't name.

Check a changed file before Envoy loads it:

```bash
envoy --mode validate -c /etc/envoy/envoy.yaml
```

Once Envoy runs, crawl-signer checks those four parts in the configuration Envoy reports on its admin socket:

```bash
sudo crawl-signer -config /etc/crawl-signer/config.json -check-envoy /run/envoy/admin.sock
```

It prints `Envoy's static configuration has everything crawl-signer relies on` and exits `0`, or one line per
difference and exits `1`. [Envoy interface](../reference/envoy-interface.md#check-a-running-envoy) lists what it
reads. Run it after every change to Envoy's configuration.

## 3. Restrict what Envoy can reach

crawl-signer refuses internal addresses written in a URL, but a public name can resolve to an internal address. The
host's firewall must stop Envoy from connecting to them (environment property
[E3](../reference/guarantees.md#environment-properties)). [`examples/firewall.nft`](../../examples/firewall.nft) is an
nftables table that lets Envoy's user connect only to public addresses on ports 80 and 443. It is a table of its own,
so it leaves other rules alone:

```bash
install -m 0644 firewall.nft /etc/nftables.d/crawl-gateway.nft
nft -f /etc/nftables.d/crawl-gateway.nft
```

`nft -f` applies it until the next boot. To keep it, add `include "/etc/nftables.d/crawl-gateway.nft"` to the file
your distribution's nftables service loads, `/etc/nftables.conf` on Debian and Ubuntu.

DNS goes to the resolver in `/etc/resolv.conf`; if that is on a private address, add an `accept` for it before the
`reject` rules, where the file's comment shows one.

To send from addresses only the gateway uses, add them to the host, give both forward proxy clusters an
[`upstream_bind_config`](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/cluster/v3/cluster.proto#envoy-v3-api-field-config-cluster-v3-cluster-upstream-bind-config)
with those addresses, and drop anything else sent from them:

```text
    ip saddr 192.0.2.10 meta skuid != "envoy" counter drop
```

## 4. Let callers on other hosts in

The example listens on `127.0.0.1:3128` only. Listening on another address makes the gateway an open proxy for whoever
can reach it, under your bot's name. Pick one way to let only your crawlers in (environment property
[E5](../reference/guarantees.md#environment-properties)):

- **Network policy.** Listen on a private interface and add Envoy's
  [network RBAC filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/listeners/network_filters/rbac_filter)
  before the HTTP connection manager, allowing only your crawlers' source ranges:

  ```yaml
  - name: envoy.filters.network.rbac
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.network.rbac.v3.RBAC
      stat_prefix: callers_rbac
      rules:
        action: ALLOW
        policies:
          crawlers:
            permissions: [{ any: true }]
            principals:
            - remote_ip: { address_prefix: 10.20.0.0, prefix_len: 16 }
  ```

- **A tailnet.** Keep the loopback listener and publish it with `tailscale serve --proxy-protocol=2`. Add Envoy's
  `proxy_protocol` listener filter, so the access log records the caller's tailnet address as `caller_address`;
  `tailscale whois <address>` names the node. Restrict who can reach the service in the tailnet policy.
- **Client certificates.** Terminate TLS on the listener and require certificates from your own CA.

## 5. Check it works

```bash
systemctl enable --now crawl-signer envoy
curl -sS -o /dev/null -w '%{http_code}\n' --proxy http://127.0.0.1:3128 http://example.com/
curl -sS -D - -o /dev/null --proxy http://127.0.0.1:3128 -X POST http://example.com/ | grep -i x-crawl-gateway-refusal
journalctl -u envoy -n 2 -o cat
```

The first prints the origin's status, `200`. The second prints `x-crawl-gateway-refusal: method`. Envoy's access
log shows both, with `"verdict":"ok"` and `"verdict":"method"`. From the gateway host, a request Envoy sends to an
internal address now fails at the firewall:

```bash
sudo -u envoy curl -sS --max-time 3 http://10.0.0.1/ ; echo $?
```

prints a refused connection and a non-zero exit status.

## Next

- [Run several gateways](run-several-gateways.md) so that one can stop without stopping the crawl.
- [Deploy on Kubernetes](deploy-on-kubernetes.md) for the same gateway as a pod.
- [Become a verified bot](become-a-verified-bot.md) to publish your key and register it.
- [Metrics](../reference/metrics.md) to monitor verdicts, robots.txt fetches and the signing key.
