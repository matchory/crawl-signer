# Take requests by hostname suffix

At the end, a caller reaches an origin through the gateway by adding a suffix to its hostname:
`www.example.com.egress.internal` for `www.example.com`. It needs no proxy setting, so this works for clients that
have none, and for clients that must be given an `https://` URL.

You need the gateway running ([Deploy with Envoy](deploy-with-envoy.md)) and a suffix under a name you control,
such as `.egress.internal`, that no origin you crawl ends in.

## How it works

1. Your DNS answers every name under the suffix with the gateway's address: a wildcard record, `*.egress.internal`.
2. The caller connects to the gateway as to a web server and asks for `www.example.com.egress.internal`.
3. A Lua filter in Envoy removes the suffix, before anything else reads the request.
4. From there the request is the one a proxy caller would have sent: crawl-signer checks `www.example.com`, applies
   its robots.txt and signs for it, and Envoy fetches it over https.

crawl-signer doesn't know about the suffix. Every [guarantee](../reference/guarantees.md) holds for the name
without it: `10.0.0.1.egress.internal` is refused as `target`, like `10.0.0.1`.

## 1. Add the filter

Copy [`examples/suffix.lua`](../../examples/suffix.lua) to `/etc/envoy/suffix.lua` and set `suffix` in it to yours,
in lowercase, with its leading dot. In `envoy.yaml`, add the filter to `http_filters`, before `ext_proc`:

```yaml
          http_filters: &filters
          - name: envoy.filters.http.lua
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
              default_source_code:
                filename: /etc/envoy/suffix.lua
          - name: envoy.filters.http.ext_proc
```

It must come first: a filter after `ext_proc` would change the name after crawl-signer checked and signed for
another. The filter finds the suffix in any case and with a trailing dot, keeps a port, and leaves a name without
the suffix alone, so proxy callers keep working on the same listener.

## 2. Point the suffix at the gateway

Add the wildcard record to the DNS your callers use, and make the `callers` listener reachable for them:
[Let callers on other hosts in](deploy-with-envoy.md#4-let-callers-on-other-hosts-in) applies unchanged, since
whoever reaches the listener sends requests under your bot's name.

For `https://` URLs, the listener must also terminate TLS, with a certificate your callers accept for every name
under the suffix. How is yours to decide, and crawl-signer has no part in it. Know one thing before you choose: a
wildcard certificate for `*.egress.internal` covers one label, so it matches `example.egress.internal` and not
`www.example.com.egress.internal`.

## 3. Check it works

Without DNS, `curl` can stand in for the wildcard record:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' --connect-to ::127.0.0.1:3128 http://example.com.egress.internal/
curl -sS -D - -o /dev/null --connect-to ::127.0.0.1:3128 http://10.0.0.1.egress.internal/ |
  grep -i x-crawl-gateway-refusal
journalctl -u envoy -n 2 -o cat
```

The first prints the origin's status, `200`. The second prints `x-crawl-gateway-refusal: target`. Envoy's access log
shows both under the names without the suffix, `example.com` and `10.0.0.1`. Then run
[`-check-envoy`](../reference/envoy-interface.md#check-a-running-envoy): it still finds the configuration to meet
E1.

## What it doesn't do

- **Browsers still don't work.** A page's links, scripts and images name the real hosts, so a browser fetches them
  directly, past the gateway, and the page's own origin is the suffixed name, which breaks its cookies and
  cross-origin rules.
- **A redirect leaves the suffix.** An origin's `Location: https://www.example.com/next` reaches the caller as it
  is. A caller that follows redirects must add the suffix to the new URL itself.
- **The scheme to the origin is still the scheme header's.** `https://` or `http://` in the caller's URL says how
  it reaches the gateway. The gateway fetches over https unless the caller sets
  [`scheme_header`](../reference/config.md#scheme_header) to `http`.
- **An origin whose name ends in the suffix can't be crawled** through this listener: its name loses the suffix
  too.
