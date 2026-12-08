# Configuration

crawl-signer reads one JSON file, named by `-config`, at startup:

```bash
crawl-signer -config /etc/crawl-signer/config.json
```

It refuses to start when a required field is missing, a value is invalid or the file has a field it doesn't know,
and prints which. A change takes effect at the next start, except to the keys and the `Signature-Agent` forms, which a
[reload](#reload) applies.

```json
{
  "listen": "/run/crawl-signer/grpc.sock",
  "envoy_socket": "/run/envoy/internal.sock",
  "metrics_listen": "127.0.0.1:9100",
  "directory_listen": "127.0.0.1:9200",
  "user_agent": "Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example.com)",
  "from": "bot@example.com",
  "signature_agent": "https://bot.example.com",
  "robots_agent": "ExampleBot",
  "robots_cache_bytes": 67108864,
  "max_crawl_delay_seconds": 60,
  "scheme_header": "x-crawl-scheme",
  "refusal_header": "x-crawl-gateway-refusal",
  "signing_key": { "private_key": { "filename": "/run/credentials/crawl-signer.service/key.pem" } }
}
```

## Fields

| Field | Type | Required | Default |
| --- | --- | --- | --- |
| [`listen`](#listen) | path | yes | |
| [`envoy_socket`](#envoy_socket) | path | yes, unless `skip_robots_txt` | |
| [`user_agent`](#user_agent) | string | yes | |
| [`signature_agent`](#signature_agent) | `https://` URL | yes | |
| [`robots_agent`](#robots_agent) | product token | yes, unless `skip_robots_txt` | |
| [`robots_cache_bytes`](#robots_cache_bytes) | integer, bytes | yes, unless `skip_robots_txt` | |
| [`signing_key`](#signing_key) | a private key or a Transit key | yes | |
| [`from`](#from) | string | no | none |
| [`signature_agent_form`](#signature_agent_form) | `"dictionary"` or `"string"` | no | `"dictionary"` |
| [`signature_agent_form_by_host`](#signature_agent_form_by_host) | object: hostname to form | no | none |
| [`signature_components`](#signature_components) | list of components | no | none |
| [`signature_nonce`](#signature_nonce) | boolean | no | `false` |
| [`admin_listen`](#admin_listen) | TCP address | no | none: no admin listener |
| [`metrics_listen`](#metrics_listen) | TCP address | no | none: no metrics-only listener |
| [`directory_listen`](#directory_listen) | TCP address | no | none: no key directory |
| [`published_keys`](#published_keys) | list of keys | no | none |
| [`max_crawl_delay_seconds`](#max_crawl_delay_seconds) | integer, seconds | no | `60` |
| [`max_retry_after_seconds`](#max_retry_after_seconds) | integer, seconds | no | `3600` |
| [`state_file`](#state_file) | path | no | none: what crawl-signer knows about origins is lost at a restart |
| [`pacing_store`](#pacing_store) | object | no | none: each instance paces on its own |
| [`reload_interval_seconds`](#reload_interval_seconds) | integer, seconds | no | `0`: reload only on `SIGHUP` |
| [`scheme_header`](#scheme_header) | header name | no | `x-crawl-scheme` |
| [`refusal_header`](#refusal_header) | header name | no | `x-crawl-gateway-refusal` |
| [`skip_robots_txt`](#skip_robots_txt) | boolean | no | `false` |
| [`allow_internal_targets`](#allow_internal_targets) | boolean | no | `false` |
| [`log_format`](#log_format) | `"text"` or `"json"` | no | `"text"` |

The smallest configuration has the seven required fields; [Getting started](../getting-started.md#3-configure-crawl-signer)
shows one.

## Reload

On `SIGHUP`, crawl-signer reads the file again and applies [`signing_key`](#signing_key) and
[`published_keys`](#published_keys): it opens the keys, checks each `keyid`, and from then on signs requests and the
key directory with them. It also applies [`signature_agent_form`](#signature_agent_form),
[`signature_agent_form_by_host`](#signature_agent_form_by_host), [`signature_components`](#signature_components) and
[`signature_nonce`](#signature_nonce). The robots.txt cache and each origin's pacing stay, and no request is refused
meanwhile.

```bash
systemctl reload crawl-signer    # or: kill -HUP <pid>, docker compose kill -s HUP crawl-signer
```

- Every other setting keeps the value crawl-signer started with. If one differs in the file, crawl-signer logs a
  warning and applies the keys and the signature settings anyway.
- If the file doesn't parse, a key can't be opened, Transit doesn't answer or a `keyid` isn't its key's thumbprint,
  crawl-signer logs the error and keeps the running keys and signature settings.
- A secret in a file is read again. One in an `environment_variable` can't change while the process runs.
- A signature made with the old key or settings is no longer sent: the first request to each authority after a
  reload is signed again.

crawl-signer logs `crawl-signer reloaded its keys and Signature-Agent forms` with the `keyid` now signing and the
signature components and nonce setting, and counts
every reload in
[`crawl_signer_reloads_total`](metrics.md) as `ok` or `error`.

With [`reload_interval_seconds`](#reload_interval_seconds), crawl-signer reloads by itself when the configuration
file or a key file changes.

## Refresh robots.txt

crawl-signer fetches an origin's robots.txt again when its copy expires, at most 24 hours after the last fetch. When
a site has changed its file and you don't want to wait, ask the running crawl-signer to fetch it now:

| With | One origin | Every cached origin |
| --- | --- | --- |
| The command | `crawl-signer -config <file> -refresh-robots https://example.com` | `crawl-signer -config <file> -refresh-robots '*'` |
| The [admin listener](#admin_listen) | `POST /robots/refresh?origin=https://example.com` | `POST /robots/refresh?origin=*` |
| A signal | | `SIGUSR1` |

Write an origin as `https://example.com`, `http://example.com`, or `example.com` for https. A robots.txt belongs to
a scheme and a host, as in [C1](guarantees.md#c1-a-path-robotstxt-disallows-is-not-fetched). The path of a page, such
as `https://example.com/page`, is an error. A port other than the scheme's fails: crawl-signer sends no request to
one, robots.txt included
([C3](guarantees.md#c3-only-a-fetch-leaves-get-or-head-without-a-body-to-a-public-host-on-the-schemes-default-port)).

For one origin, crawl-signer fetches the whole file at once and waits for it:

- The rules it gives apply from the next request on. Each origin's pacing stays.
- crawl-signer does this for an origin at most once a minute, and refuses when asked again sooner.
- While the origin's `Retry-After` pause lasts, crawl-signer refuses and fetches nothing
  ([C2](guarantees.md#c2-requests-to-an-origin-are-at-least-its-crawl-delay-apart-and-pause-when-it-asks)).
- If the fetch fails, or the origin answers `429` or `5xx`, crawl-signer says so and the copy from before applies, as
  after any failed fetch.

For every cached origin, crawl-signer fetches nothing at once. Each copy is due at its origin's next request. A 2xx
copy still decides that request, and the new fetch decides the one after it. Without a 2xx copy, such as after a
`404`, that request waits for the fetch, as when a copy expires. An origin whose last fetch failed is due too,
before its wait of 5 minutes to an hour is over. crawl-signer therefore does this at most once a minute, and refuses
when asked again sooner; `SIGUSR1` then only logs a warning.

The command asks crawl-signer over its [`listen`](#listen) socket, so it runs on the gateway host or in the
container, as a user that may connect to the socket. With `-socket <path>` it reads no configuration file. It prints
what happened, and exits `0` when the robots.txt was fetched again and `1` when not:

```bash
docker compose exec crawl-signer /crawl-signer -socket /run/crawl-signer/grpc.sock -refresh-robots https://example.com
```

The admin listener answers:

| Status | Meaning |
| --- | --- |
| `204` | The robots.txt was fetched again, or every copy is due |
| `400` | `origin` is missing or isn't an origin |
| `405` | The request isn't a `POST` |
| `409` | [`skip_robots_txt`](#skip_robots_txt) is set, so there is nothing to refresh |
| `429` | That origin's robots.txt was fetched this way, or every copy was made due, less than a minute ago; `Retry-After` is `60`. Or the origin asked for a pause; `Retry-After` is the seconds left |
| `502` | The fetch failed; the body says why |
| `504` | The fetch hasn't answered after 8 seconds. It carries on, and applies when it answers |

crawl-signer logs `robots.txt fetched again` with the origin, or
`every cached robots.txt is fetched again at its origin's next request` with their number.

## `listen`

| Type | Default |
| --- | --- |
| path | required |

The Unix socket Envoy's `ext_proc` filter connects to. crawl-signer removes a file at this path, creates the socket
and gives it mode `0660`, so a process in its group can connect. Point Envoy's `crawl_signer` cluster at it.

## `envoy_socket`

| Type | Default |
| --- | --- |
| path | required, unless [`skip_robots_txt`](#skip_robots_txt) |

The Unix socket of Envoy's internal listener. crawl-signer fetches robots.txt through it, so a fetch leaves the way a
crawl does. See [Envoy interface](envoy-interface.md#the-internal-listener).

## `admin_listen`

| Type | Default |
| --- | --- |
| TCP address | none |

Where crawl-signer serves its admin listener, such as `127.0.0.1:9100`:

| Request | Answer |
| --- | --- |
| `GET /metrics` | The Prometheus [metrics](metrics.md) |
| `POST /robots/refresh?origin=<origin>` | Fetches that origin's robots.txt again: [Refresh robots.txt](#refresh-robotstxt) |

The listener has no authentication. Whoever can connect to it can make crawl-signer fetch the robots.txt of any
origin, signed as your bot, once a minute per origin. Bind it to the loopback address, or to an address only hosts
you trust can reach. For a network that should only read the metrics, set [`metrics_listen`](#metrics_listen).

## `metrics_listen`

| Type | Default |
| --- | --- |
| TCP address | none |

Where crawl-signer serves the Prometheus [metrics](metrics.md) at `/metrics` and nothing else, such as
`192.0.2.10:9101`. Use it when your metrics collector connects from a network that mustn't reach the
[admin listener](#admin_listen). Both can be set, on different addresses: the same address for both stops startup.

## `directory_listen`

| Type | Default |
| --- | --- |
| TCP address | none |

Where crawl-signer serves your signed key directory at `/.well-known/http-message-signatures-directory`, such as
`127.0.0.1:9200`. Your site at [`signature_agent`](#signature_agent) forwards that path here. Without it, crawl-signer
serves no directory. [Become a verified bot](../guides/become-a-verified-bot.md#publish-the-key-directory) sets it up.

## `user_agent`

| Type | Default |
| --- | --- |
| string | required |

The `User-Agent` of every request that leaves. It must contain [`robots_agent`](#robots_agent).

## `from`

| Type | Default |
| --- | --- |
| string | none |

The `From` header of every request that leaves: an address site operators can write to. Without it, requests leave
without `From`.

## `signature_agent`

| Type | Default |
| --- | --- |
| `https://` URL | required |

The `Signature-Agent`: the origin under which you publish your
[key directory](../guides/become-a-verified-bot.md#publish-the-key-directory), such as `https://bot.example.com`. It
may contain only printable ASCII other than `"` and `\`, since it is sent inside a quoted string.

## `signature_agent_form`

| Type | Default |
| --- | --- |
| `"dictionary"` or `"string"` | `"dictionary"` |

How `Signature-Agent` is sent and covered by the signature.

| Form | `Signature-Agent` | Covered component |
| --- | --- | --- |
| `dictionary` | `sig1="https://bot.example.com"` | `"signature-agent";key="sig1"` |
| `string` | `"https://bot.example.com"` | `"signature-agent"` |

The two forms come from different revisions of the Web Bot Auth drafts, and a verifier need not accept both.
[Signatures](../explanation/signatures.md#the-signature-agent-form) explains which.

## `signature_agent_form_by_host`

| Type | Default |
| --- | --- |
| object: hostname to `"string"` or `"dictionary"` | none |

The form for single origins, where it differs from [`signature_agent_form`](#signature_agent_form):

```json
"signature_agent_form": "string",
"signature_agent_form_by_host": {
  "example.com": "dictionary",
  "api.example.com": "string"
}
```

- An entry applies to its host and every subdomain of it, on any port. `example.com` covers `www.example.com`, and
  not `notexample.com`.
- When several entries match, the longest hostname decides. Here `v1.api.example.com` gets the string form, and
  `www.example.com` the dictionary form.
- A host that no entry matches gets `signature_agent_form`.

A hostname is written in lowercase, without a port, a trailing dot or a wildcard. An internationalized name is
written in its `xn--` form. Any other key stops startup.

A [reload](#reload) applies a change to this list and to `signature_agent_form`, without a restart.

## `signature_components`

| Type | Default |
| --- | --- |
| list of `"@method"`, `"@path"`, `"@query"`, `"@target-uri"` | none |

What a signature covers beyond `@authority` and `Signature-Agent`, which it always covers. Each narrows the requests
a signature is good for, as [Signatures](../explanation/signatures.md#what-is-signed) explains:

| Component | Value | Example |
| --- | --- | --- |
| `@method` | The method | `GET` |
| `@path` | The path, without the query | `/page` |
| `@query` | `?` and the query; `?` alone without one | `?x=1` |
| `@target-uri` | The URL the origin receives, with the host as the caller sent it | `https://example.com/page?x=1` |

```json
"signature_components": ["@method", "@path", "@query"]
```

- A signature covers them in the order of the table, whatever order the list has. A value not in the table, or one
  listed twice, stops startup.
- With any of them, or with [`signature_nonce`](#signature_nonce), each request is signed on its own and no signature
  is cached. With a [Transit key](#signing_keytransit) that is one call to Transit per request. One failed call
  pauses the key for a second, then lets one call at a time test it: meanwhile every request is refused as
  [`signing`](refusals.md), as there is no cached signature to send instead.
- The values are those crawl-signer sees. A route that rewrites the path or the host after `ext_proc` breaks the
  signature: [Deploy with Envoy](../guides/deploy-with-envoy.md).

A [reload](#reload) applies a change.

## `signature_nonce`

| Type | Default |
| --- | --- |
| boolean | `false` |

Adds a `nonce` parameter to each signature: 32 random bytes, base64url without padding. A verifier that remembers
the nonces it has seen can refuse a signature sent twice. What a verifier does with it is up to the verifier.

Like a component, a nonce has each request signed on its own: see
[`signature_components`](#signature_components). A [reload](#reload) applies a change.

## `robots_agent`

| Type | Default |
| --- | --- |
| product token | required, unless [`skip_robots_txt`](#skip_robots_txt) |

The name robots.txt groups are matched against, such as `ExampleBot`. It may contain only letters, `_` and `-`
(RFC 9309, section 2.2.1), and it must appear in `user_agent`, compared without case, so site operators can tell
from their logs which group applies.

## `robots_cache_bytes`

| Type | Default |
| --- | --- |
| integer, bytes | required, unless [`skip_robots_txt`](#skip_robots_txt) |

How much memory the parsed robots.txt rules may take. Past it, the least recently used origins are dropped and
fetched again when next needed. The size is an estimate: each origin counts about 260 bytes plus its name, and each
rule 32 bytes plus its pattern. 64 MiB holds tens of thousands of typical origins.

## `max_crawl_delay_seconds`

| Type | Default |
| --- | --- |
| integer, seconds | `60` |

The longest `Crawl-delay` crawl-signer applies, at most `86400`. A robots.txt asking for more gets this; `0` means the
default. A site
with `Crawl-delay: 86400` would otherwise allow one request a day. For this long after it starts, crawl-signer also
refuses a `/robots.txt` request to an origin whose robots.txt it hasn't fetched yet, as it doesn't know the delay.
[robots.txt](../explanation/robots-txt.md#crawl-delay) explains the pacing.

## `max_retry_after_seconds`

| Type | Default |
| --- | --- |
| integer, seconds | `3600` |

The longest an origin's `Retry-After` on a `429` or `503` holds requests to it, at most `604800` (a week); `0` means
the default. A site that
asks for a day still gets requests after an hour, and can ask again.

## `state_file`

| Type | Default |
| --- | --- |
| path | none: what crawl-signer knows about origins is lost at a restart |

The file crawl-signer keeps each origin's `Retry-After` hold and its last request in, so they outlast a restart. The
robots.txt copies go in a second file beside it, `<state_file>.robots`: a new hold is written within 10 seconds, and
the copies, which can be as large as the cache, aren't written with it. Both are read at startup only; a reload
doesn't change them. Give each instance a path of its own, on a local filesystem: crawl-signer locks
`<state_file>.lock` and `<state_file>.robots.lock` while it runs, and those locks don't hold on a network filesystem.
Only crawl-signer may write the files, the lockfiles and their directory
([E7](guarantees.md#environment-properties)).

crawl-signer writes `state_file`:

- at startup, with the holds it just restored, but without the last requests;
- while it runs, every 10 seconds if a hold was added or lengthened, again without the last requests;
- at shutdown, after the last request has been answered or 10 seconds have passed, with the last requests and the
  time from which that run paced the origins it had none for. This is the only clean snapshot.

It writes `<state_file>.robots` once a minute if robots.txt copies changed, and at shutdown if they changed since.

At startup, it restores:

- the holds, from any snapshot, each capped at [`max_retry_after_seconds`](#max_retry_after_seconds) from the start;
- the last requests, only from a clean snapshot written less than
  [`max_crawl_delay_seconds`](#max_crawl_delay_seconds) before the start. An older one can predate a run without the
  file, whose requests it doesn't hold, and its last requests are past the cap anyway. An origin absent from it
  waits from when that run started pacing such origins, or from the cap before the start if that is later: a run
  that started after a crash and stopped within the cap passes its start on. If the snapshot was written under a
  lower `max_crawl_delay_seconds`, the origins absent from it are paced as after a start without the file;
- the robots.txt copies, only if `<state_file>.robots` was written by the same crawl-signer version for the same
  [`robots_agent`](#robots_agent). They keep the times of their fetch, and the least recently used are dropped past
  [`robots_cache_bytes`](#robots_cache_bytes).

If `<state_file>.robots` was written later than the start, the clock has gone back since. Each copy's fetch and
expiry times then move back by as much. A last request or a fetch time that still lies in the future is taken as
now, and a copy expires at most 24 hours after the start.

crawl-signer then logs `state restored` with `clean` and the counts `paced`, `holds` and `copies`. When the origins
absent from the file wait their delay from the start, `pacing` says why: `crash snapshot` for a file no clean shutdown
wrote, `older than max_crawl_delay_seconds`, or `written under a lower max_crawl_delay_seconds`.
[Restarts](../explanation/limitations.md#restarts) says what each case means for your crawl.

Each file is handled on its own:

| At startup | Then |
| --- | --- |
| No file | crawl-signer starts as without it. It writes `state_file` at once, and `<state_file>.robots` once copies change |
| A file, a lockfile or the directory can't be opened or read: permission denied, an I/O error, a directory where a file should be | crawl-signer stops, naming the reason |
| The startup write fails, as in a directory crawl-signer can't write | crawl-signer stops, naming the reason |
| Another process holds a lockfile | crawl-signer stops: `state lock <path>.lock is held by another process` |
| A file is larger than its size bound, isn't valid JSON, or has another format version | crawl-signer logs `state_file's contents are ignored` with the reason and the path, starts as without that file, and replaces it at its next write |

`state_file`'s size bound is 16 MiB; `<state_file>.robots`'s is twice `robots_cache_bytes` plus 1 MiB. A write of
`state_file` that would exceed its bound leaves out all last requests, which makes the snapshot not clean, then
holds, those ending soonest first. A write of `<state_file>.robots` leaves out copies, least recently used first.
crawl-signer logs `state_file left out entries to fit its size bound` and counts them in
[`crawl_signer_state_entries_dropped_total`](metrics.md). A hold left out is tried again at the next tick. A
`<state_file>.robots` written under a larger `robots_cache_bytes` than the current one can exceed the current bound.
It is then ignored as a whole.

A write goes to a temporary file in the same directory, the file's name with `.tmp-` and a suffix, with mode `0600`.
That file is then renamed over the old one, so a reader finds the old snapshot or the new one, never part of one. A
write that fails while crawl-signer runs is logged as `state_file not written; the next tick tries again` and doesn't
stop it. One that fails at shutdown is logged as `state_file not written at shutdown; the next start restores no
pacing`, or `… restores older robots.txt copies`. One whose new file is in place, but whose directory couldn't be
synced, is logged as `state_file written, but a power loss may undo it`, or `state_file written at shutdown, …` at
shutdown; at startup it stops crawl-signer, as a power loss could bring back a clean snapshot older than the run.
All of these name the file, and count as `error` in [`crawl_signer_state_writes_total`](metrics.md).

The shutdown writes come after the last requests are answered or 10 seconds have passed. A supervisor that kills
crawl-signer before then leaves the files as after a crash, so its stop timeout must exceed 10 seconds plus the
writes. systemd's default of 90 seconds and Kubernetes' default grace period of 30 seconds are enough. Docker
Compose's default of 10 seconds isn't: `examples/compose.yaml` sets `stop_grace_period: 20s`.

## `pacing_store`

| Type | Default |
| --- | --- |
| object with `redis` | none: each instance keeps holds and pacing in its own memory |

Where crawl-signer keeps each origin's `Retry-After` hold and the slot its `Crawl-delay` gives, so that every
instance with the same store paces an origin as one. Redis is the only store. [Share pacing between
gateways](../guides/share-pacing-between-gateways.md) sets one up. It is read at startup only; a reload doesn't change
it.

```json
"pacing_store": {
  "redis": {
    "address": "redis.example.internal:6379",
    "tls": true,
    "username": "crawl-signer",
    "password": {"filename": "/run/secrets/redis-password"}
  }
}
```

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `address` | `host:port`, or `unix:///path` for a socket | required | |
| `tls` | boolean | `false` | Connects with TLS 1.2 or later and checks the server's certificate against the system's roots |
| `username` | string | none: Redis's `default` user | |
| `password` | a data source, as [`private_key`](#signing_keyprivate_key) has | none | Read once at startup; whitespace around it is dropped |
| `key_prefix` | string | `crawl-signer:` | Comes before every key crawl-signer writes |
| `timeout_ms` | integer, milliseconds | `50` | How long each call to Redis may take, connecting included, from 1 to 10000 |

crawl-signer keeps two keys per origin, both with the origin in a hash tag:

| Key | Lives |
| --- | --- |
| `<key_prefix>hold:{<origin>}` | As long as the hold, capped at [`max_retry_after_seconds`](#max_retry_after_seconds) |
| `<key_prefix>slot:{<origin>}` | As long as the origin's `Crawl-delay`, capped at [`max_crawl_delay_seconds`](#max_crawl_delay_seconds) |

Redis removes each when it expires; crawl-signer compares no clocks. A request takes the slot only if it is free.
When two instances hold different copies of an origin's robots.txt, and so disagree on its delay, the larger one
applies. An origin without a `Crawl-delay` has no slot and costs no call but the hold check.

Two more keys, `<key_prefix>{state}:epoch` and `<key_prefix>{state}:fresh`, tell crawl-signer that Redis has lost its
keys. Each instance looks for them at startup and then once a second. When the epoch key is missing, every origin
waits its delay from then, as after a restart without [`state_file`](#state_file): Redis can't say which origins had
a request just before.

When a call fails or takes longer than `timeout_ms`, the request is refused as
[`503 pacing`](refusals.md#reasons). So is every paced request until crawl-signer has reached Redis once. A hold
Redis doesn't take is kept by the instance that saw the origin's answer: it refuses the origin from then on, and
writes the hold to Redis, for what is left of it, within a second of Redis answering again. crawl-signer logs
`pacing store failed` with the `operation` when its calls start failing, and `pacing store answers again` when they
stop.
[`crawl_signer_pacing_store_seconds` and `crawl_signer_pacing_store_errors_total`](metrics.md) count every call.

With `pacing_store`, `state_file` keeps only the robots.txt copies, in `<state_file>.robots`. Holds and pacing are in
Redis alone. At startup crawl-signer still reads `state_file`, if it is there, and hands the holds in it on to Redis
as it does a hold Redis didn't take; it doesn't write the file again. The last requests in it aren't handed on. What
C2 then relies on, Redis included, is in [Guarantees](guarantees.md#environment-properties).

## `reload_interval_seconds`

| Type | Default |
| --- | --- |
| integer, seconds | `0`: never |

How often crawl-signer looks at the configuration file and the private key files it names. When one of them has
changed, it [reloads](#reload), as on `SIGHUP`. At most `86400` (a day).

A reload that fails is tried again at every interval until one succeeds. crawl-signer logs why once, and counts
every try in [`crawl_signer_reloads_total`](metrics.md).

crawl-signer looks at files only. To sign with another version of a Transit key, change `version` in the
configuration file. [Rotate the key](../guides/choose-a-signing-key.md#rotate-the-key) says when to set this.

## `scheme_header`

| Type | Default |
| --- | --- |
| string, a header name | `x-crawl-scheme` |

The request header that chooses plain http: `http` or `https`, exactly, and https without it. Envoy's routes must
choose the plain-http cluster by the same header, before crawl-signer runs, so crawl-signer checks and signs for the
scheme the route chose. crawl-signer sends it with its own robots.txt fetches of a plain-http origin; the route removes
it before the request leaves. It can't be a header crawl-signer sets or Envoy needs: `Host`, `X-Forwarded-Proto`,
`User-Agent`, `From`, the signature headers, or `refusal_header`.

Change the route's match and its `request_headers_to_remove` when you change this one. If the route still chooses by
`X-Crawl-Scheme: http`, a request that sends it goes out over plain http, while crawl-signer, seeing no
`scheme_header`, checks the https origin's robots.txt and signs for https. If the route doesn't remove the new header,
it reaches the origin.

## `refusal_header`

| Type | Default |
| --- | --- |
| string, a header name | `x-crawl-gateway-refusal` |

The response header that carries the reason when crawl-signer refuses a request. crawl-signer's robots.txt fetcher
takes a response with it as Envoy's refusal, not the origin's answer.

## `skip_robots_txt`

| Type | Default |
| --- | --- |
| boolean | `false` |

With `true`, crawl-signer neither checks robots.txt nor paces by `Crawl-delay`: it applies the static rules and signs.
For callers whose own crawler applies robots.txt; a bot that verifies with Web Bot Auth must still honour it. The
`robots` metadata is `off`, and `envoy_socket`, `robots_agent` and `robots_cache_bytes` aren't needed.

## `allow_internal_targets`

| Type | Default |
| --- | --- |
| boolean | `false` |

With `true`, crawl-signer lets through a literal internal address (`localhost`, a private, loopback or link-local
range) instead of refusing it as `target`. For an operator whose firewall alone decides what Envoy may reach; that
firewall then has to stop every internal address, as it already must for names that resolve to one.

## `log_format`

| Type | Default |
| --- | --- |
| `"text"` or `"json"` | `"text"` |

How crawl-signer writes its log, on standard error.

With `text`, a line has the time, the level, the message and the record's keys:

```text
2026/12/01 18:08:25 INFO crawl-signer started version=1.3.0 listen=/run/crawl-signer/grpc.sock keyid=poqk…
```

With `json`, a line is one JSON object. `time`, `level` and `msg` come first, then the record's keys:

```json
{"time":"2026-12-01T18:08:25.100049+01:00","level":"INFO","msg":"crawl-signer started","version":"1.3.0","listen":"/run/crawl-signer/grpc.sock","keyid":"poqk…"}
```

The format applies once the configuration is read. An error that stops crawl-signer before that, such as a file that
doesn't parse, is a line of text: `crawl-signer: <error>`. With `json`, an error after that is a record with the
message `crawl-signer stopped` and the error under `err`.

## `signing_key`

The Ed25519 key that signs requests: exactly one of `private_key` and `transit`.
[Choose a signing key](../guides/choose-a-signing-key.md) compares them.

### `signing_key.keyid`

| Type | Default |
| --- | --- |
| string | the key's thumbprint; required with `transit` |

The `keyid` of each signature: the key's [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) JWK thumbprint, as Web
Bot Auth requires. For a private key crawl-signer computes it. For a Transit key you must set it, and crawl-signer
reads the key's public part at startup to check it. Either way, crawl-signer refuses to start if the `keyid` isn't the
key's thumbprint, and a [reload](#reload) with such a `keyid` keeps the running key.

### `signing_key.private_key`

| Type | Default |
| --- | --- |
| [data source](#data-sources) | none |

The private key, in one of two formats:

- PEM-encoded PKCS #8, as `openssl genpkey -algorithm ed25519` writes it;
- a JWK with `"kty": "OKP"`, `"crv": "Ed25519"`, the public part `x` and the private part `d`.

### `signing_key.transit`

An [OpenBao](https://openbao.org) or Vault [Transit](https://openbao.org/docs/secrets/transit/) key of type
`ed25519`. crawl-signer sends what it needs signed to `<address>/v1/<mount>/sign/<key>` and never sees the private
key. A sign call times out after 2 seconds.

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `address` | `unix:///path` or `http(s)://host:port` | required | A local proxy's socket, or the server |
| `mount` | string | `transit` | The Transit mount's path |
| `key` | string | required | The key's name, without a slash |
| `version` | integer ≥ 1 | required | The key version to sign with, so a rotation takes effect only when you change it |
| `token` | [data source](#data-sources) | none | The token, sent as `X-Vault-Token`. Leave it out behind a proxy that adds the token, such as OpenBao Proxy or Vault Agent with `use_auto_auth_token` |

Leading and trailing whitespace is removed from the token. When Transit answers `403`, crawl-signer reads the token
again and, if it changed, retries once with the new one, so a token an agent renews in a file is picked up without a
restart. For `https` addresses, crawl-signer trusts the system's CA
certificates; set `SSL_CERT_FILE` in its environment to trust another.

crawl-signer doesn't use the `VAULT_*` environment variables, such as `VAULT_ADDR` and `VAULT_TOKEN`. Set the
address and the token here.

## `published_keys`

| Type | Default |
| --- | --- |
| list of keys, each like [`signing_key`](#signing_key) | none |

Keys the [key directory](#directory_listen) lists after the signing key, and which sign it too, but which sign no
request: the next key before a rotation, the last one after it.
[Rotate the key](../guides/choose-a-signing-key.md#rotate-the-key) walks through it. Each needs its private part or
its Transit version, a key listed twice stops crawl-signer at startup, and `directory_listen` is required.

```json
"published_keys": [{ "private_key": { "filename": "/run/credentials/crawl-signer.service/next.pem" } }]
```

## Data sources

A secret's location, in the shape of Envoy's
[`DataSource`](https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/core/v3/base.proto#config-core-v3-datasource):
exactly one of these fields.

| Field | Reads |
| --- | --- |
| `filename` | the file's content |
| `environment_variable` | the variable's value; a variable that is unset or empty is an error |
| `inline_string` | the string itself |
