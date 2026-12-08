# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `signature_components` has signatures cover any of `@method`, `@path`,
  `@query` and `@target-uri` beyond `@authority` and `Signature-Agent`, and
  `signature_nonce` adds a random nonce, as the Web Bot Auth draft
  recommends to narrow a signature. With either, each request is signed on
  its own instead of once per host every 30 seconds. Both are off by
  default, and a reload applies them.
- `state_file` keeps each origin's `Retry-After` hold and its last request
  in a file across restarts, and its robots.txt copy in
  `<state_file>.robots` beside it. Holds are restored after
  any restart, and copies when the same crawl-signer version wrote them for
  the same `robots_agent`. The last requests are restored only after a
  clean shutdown less than `max_crawl_delay_seconds` ago, so after a crash
  every origin waits its `Crawl-delay` from the start, as before. A file
  crawl-signer can't open, write or lock stops startup. The image has
  `/var/lib/crawl-signer` for it, and the examples set it, on a volume of
  their own.
- `pacing_store` keeps `Retry-After` holds and `Crawl-delay` slots in
  Redis, so several gateways that share it pace an origin as one, and
  any gateway can take any request. A request is refused as the new
  `503 pacing`, with `Retry-After: 1`, while Redis doesn't answer within
  `timeout_ms` (50 by default). When Redis has lost its keys, every origin
  waits its delay from then. A hold Redis doesn't take is kept by the
  gateway that saw it, and written once Redis answers. With a pacing
  store, `state_file` keeps only the robots.txt copies, and hands the
  holds it had on to Redis. `crawl_signer_pacing_store_seconds` and
  `crawl_signer_pacing_store_errors_total` time and count the calls, and
  the guide "Share pacing between gateways" sets it up.

### Changed

- `Signature-Agent` is sent in the dictionary form by default,
  `sig1="https://…"`, covered as `"signature-agent";key="sig1"`: the
  working group's draft-ietf-webbotauth-httpsig-protocol requires it of
  signers. This breaks verification behind a verifier of the older string
  form, such as Cloudflare's: set `signature_agent_form` to `string`, or
  name those origins in `signature_agent_form_by_host`, to keep it.
- A request whose path has a byte outside visible ASCII is refused as
  `403 target`, as one whose authority has such a byte already was.

## [1.4.0] - 2026-12-07

### Added

- Each release has a Debian package per architecture,
  `crawl-signer_<version>_<arch>.deb`, with a build provenance
  attestation. It installs the release's binary as `/usr/bin/crawl-signer`,
  and nothing else.

### Changed

- After a restart, the first request to an origin with a `Crawl-delay` is
  refused with `429 crawl-delay` until the delay has passed since
  crawl-signer started. It went through before, though the last request
  before the restart may have been a moment earlier. A `/robots.txt`
  request to an origin whose robots.txt isn't cached yet is refused for
  `max_crawl_delay_seconds` after the start, as its delay isn't known.

## [1.3.0] - 2026-12-03

### Added

- crawl-signer fetches an origin's robots.txt again when asked, for a site
  that changed its file: with `crawl-signer -refresh-robots <origin>`, with
  `POST /robots/refresh?origin=<origin>` on the admin listener, or, for
  every cached origin, with `SIGUSR1`. Until now only a restart did that.
- `admin_listen`: a listener for the metrics and the request that fetches
  a robots.txt again. `metrics_listen` stays, and serves only the metrics.
- `log_format`: `json` writes each log line as a JSON object, for a log
  collector that parses them. The default, `text`, is the format until now.
- `signature_agent_form`: `dictionary` sends `Signature-Agent` in the
  dictionary form of the later Web Bot Auth drafts, for verifiers that
  expect it. The default, `string`, is the form sent until now, the one
  Cloudflare verifies.
- `signature_agent_form_by_host` gives single origins, and their
  subdomains, the other form, so one gateway can crawl origins behind
  verifiers that differ. A reload applies a change to either setting, and
  its two log messages name the forms beside the keys.
- `reload_interval_seconds`: crawl-signer reloads its keys by itself when
  its configuration file or a key file changes, so a container without a
  shell needs no `SIGHUP`. A reload that fails is tried again at every
  interval. The default, `0`, reloads only on `SIGHUP`.
- `-healthcheck -socket <path>` asks that socket without reading the
  configuration file, so a probe doesn't fail when the file no longer
  parses.
- `crawl_signer_reloads_total` counts reloads of the keys as `ok` or
  `error`, so a failed rotation can raise an alert.

### Changed

- A refetch of a robots.txt crawl-signer holds is conditional when the
  origin gave an `ETag` with it: it sends `If-None-Match`, and an origin
  that answers `304` isn't asked to send the same file again. Such a fetch
  counts as `3xx` in `crawl_signer_robots_fetch_total`.
- A JWK private key needs its public part `x`, as RFC 8037 requires. A JWK
  with only `d` was accepted before and now stops startup.
- A request to Transit is a `PUT`, which Transit treats like the `POST`
  before, and carries `X-Vault-Request: true`.
- A Transit `key` with a slash, or a `mount` or `key` of `.` or `..`, stops
  startup.
- With a Transit key, a `VAULT_*` environment variable whose value can't be
  used, such as a `VAULT_CACERT` that names a missing file, stops startup.
  crawl-signer still uses none of these variables.
- crawl-signer uses the [Vault API client](https://pkg.go.dev/github.com/hashicorp/vault/api)
  for Transit and [go-jose](https://github.com/go-jose/go-jose) for JWKs and
  the `keyid`, in place of its own code.

## [1.2.0] - 2026-11-30

### Added

- `examples/front-envoy.yaml` and the guide "Run several gateways": an Envoy
  that sends each origin to one of several gateways by a consistent hash of
  its host, so one gateway can stop without stopping the crawl and each
  origin's `Crawl-delay` still holds. The end-to-end test runs it in front of
  two gateways.
- `examples/suffix.lua` and the guide "Take requests by hostname suffix": an
  Envoy Lua filter that lets a caller name an origin as
  `www.example.com.egress.internal`, for clients that can't use a proxy or
  must be given an `https://` URL. crawl-signer checks and signs for the name
  without the suffix. DNS and TLS for the suffix are the operator's.
- `examples/kubernetes.yaml` and the guide "Deploy on Kubernetes": the
  gateway as one pod, with network policies in place of the host firewall
  and the listener restriction.

### Changed

- `-check-envoy` prints `Envoy's static configuration has everything
  crawl-signer relies on` when it finds no difference, in place of a message
  that named the guarantees' internal code E1.
- `examples/envoy.yaml` removes the header `x-crawl-shard`, the hash key of
  `examples/front-envoy.yaml`, before a request leaves. Add it to your
  routes' `request_headers_to_remove` before you put a front Envoy before a
  gateway.

## [1.1.0] - 2026-11-30

### Added

- `crawl_signer_robots_fetches_in_flight` and
  `crawl_signer_robots_fetches_limit` show how close a crawl is to the 256
  robots.txt fetches that run at once.
- `SIGHUP` makes crawl-signer read its configuration again and apply
  `signing_key` and `published_keys` without a restart, so a key rotation
  keeps the robots.txt cache and each origin's pacing. Other changed settings
  are logged and wait for a restart. A file that doesn't parse, a key that
  can't be opened or a `keyid` that isn't the key's thumbprint keeps the
  running keys.
- `crawl-signer -check-envoy <admin socket or config dump>` compares a
  running Envoy's static configuration with what the guarantees rely on
  (E1): the `ext_proc` filter and its failure mode, the routes that choose
  plain http, the internal listener's mark and the access log. It prints
  each difference and exits `1` if there is one.
- `examples/firewall.nft` is the nftables table of the deployment guide as a
  file, and the end-to-end test loads it: a name that resolves to an internal
  address is stopped at the firewall.

### Changed

- `robots-unavailable` is refused with `503`, not `403`: the robots.txt may
  be readable later, and a caller that treats `403` as final would drop the
  URL. This changes a status 1.0 promised to keep; a caller that matches on
  `403` for this reason must match on the refusal header instead.
- An origin's `Retry-After` hold is checked before robots.txt and the
  signature, not after: a request to a held origin is refused as
  `retry-after` even where robots.txt would refuse it, and starts no fetch of
  an expired robots.txt and no call to the signing key.
- A `User-agent` line in robots.txt names the letters, `_` and `-` it starts
  with, as RFC 9309 defines a product token and Google's parser reads it:
  `User-agent: ExampleBot2` now names `ExampleBot`. It named another bot
  before, so its group was skipped for the `*` group.
- At most 64 calls to Transit run at once; more wait for a connection within
  their 2 seconds.
- After a call to the signing key fails, crawl-signer calls it for no
  authority for a second, then with one call at a time until one succeeds.
  Meanwhile a request to an authority without a cached signature is refused
  as `signing` at once. Before, each new authority waited out its own call
  to a key that was down, up to 2 seconds each.

### Fixed

- `docs/reference/compatibility.md` said crawl-signer supports the
  dictionary form of `Signature-Agent`. It sends the structured string
  only.
- Concurrent requests to an origin without a `Crawl-delay` are no longer
  refused as `crawl-delay` now and then: the pacer read the time before
  taking its lock, so a request could seem to come before the last one.
- A robots.txt pattern with an escape such as `%60` or `%22` matches a path
  that has the character unencoded, and the other way round: a byte a URI
  can't hold unencoded is compared as its escape. `` /a`b `` passed
  `Disallow: /a%60b` before.

## [1.0.0] - 2026-11-29

### Documentation

- crawl-signer's promises move from `SECURITY.md` to
  `docs/reference/guarantees.md`, as compliance (C1 to C4: robots.txt,
  Crawl-delay and Retry-After, fetches to public hosts only, exemptions only
  by Envoy's config) and integrity (I1 to I5: nothing unchecked or unsigned,
  the gateway's identity, what a signature covers, the key directory, the
  verdict's reasons). `SECURITY.md` keeps the reporting policy. Tests name
  the new IDs.
- What works with which clients, and why `CONNECT` tunnels and headless
  browsers stay unsupported; how to run several instances so that each
  origin's pacing holds.

### Added

- The gRPC health service on crawl-signer's socket, and
  `crawl-signer -healthcheck`, which asks it and exits `0` when it serves;
  `examples/compose.yaml` starts Envoy once crawl-signer is healthy.
- Metrics: `crawl_signer_decision_seconds`,
  `crawl_signer_robots_fetch_seconds` and `crawl_signer_build_info`, and
  every `crawl_signer_requests_total` verdict from the start.
- A Transit `403` makes crawl-signer read the token again, and retry once if
  it changed.
- `examples/envoy.yaml` logs the internal listener too, so robots.txt
  fetches and their redirects leave a record.
- At most 256 robots.txt fetches run at once.
- A container image, `ghcr.io/matchory/crawl-signer:<version>` for amd64
  and arm64, with the released binaries on distroless static and a build
  provenance attestation; `examples/compose.yaml` runs it with Envoy.
- `published_keys` lists more keys in the key directory, for a rotation: each
  signs the directory, as the directory draft asks, and none signs requests.
- An origin's `Retry-After` on a `429` or `503` holds requests to it, at most
  `max_retry_after_seconds` (an hour by default): they are refused as
  `429 retry-after` until it has passed. `ext_proc` must send response
  headers (`response_header_mode: SEND`), as `examples/envoy.yaml` does.
- `skip_robots_txt` turns off robots.txt and Crawl-delay, and
  `allow_internal_targets` lets literal internal addresses through, for
  operators who apply them elsewhere. Both are off by default.
- `scheme_header` and `refusal_header` name the scheme and refusal headers;
  they default to `x-crawl-scheme` and `x-crawl-gateway-refusal`.
- The dynamic metadata has `robots_rule`, the robots.txt rule that disallowed
  a request.

### Changed

- crawl-signer sets the identity headers (`User-Agent`, `From`,
  `Signature-Agent`, `Signature-Input`, `Signature`) and leaves every other
  header alone; the allowlist of six headers is gone. Envoy's route removes
  private headers instead: `examples/envoy.yaml` lists cookies, credentials,
  forwarding and tracing headers. A caller's `From` is removed when none is
  configured. `mutation_rules.allow_envoy` is no longer needed.
- Envoy's routes choose the plain-http cluster by the scheme header, before
  crawl-signer runs: crawl-signer no longer sets `X-Crawl-Upstream`, and no
  longer clears the route cache. Change the routes as `examples/envoy.yaml`
  does; its early header mutation is gone.
- The scheme header accepts `https` as well as `http`; any other value, in
  any other case, is refused.
- crawl-signer's own robots.txt fetches send the configured scheme header.

### Removed

- `signature_agent_form`: `Signature-Agent` is always the structured
  string Cloudflare verifies. A config file that sets the field stops
  crawl-signer at startup; remove it.
- `tailscale_whois`, and the `caller` and `caller_tags` metadata. Who sent a
  request is Envoy's to record from the connection: `examples/envoy.yaml`
  logs it as `caller_address`. A config file that still sets
  `tailscale_whois` stops crawl-signer at startup; remove the field. Envoy no
  longer needs to send the `source.address` attribute.

### Fixed

- `Retry-After` accepts digits only, as RFC 9110 defines delay-seconds:
  `+30` no longer holds an origin, and a value too large to parse holds it
  for `max_retry_after_seconds` instead of being ignored.
- `examples/envoy.yaml` raises the circuit breakers of the crawl-signer and
  forward proxy clusters, and of the DNS cache, to 16384. Each ext_proc
  stream lasts the whole crawl, so Envoy's default of 1024 turned crawl 1025
  into a `500`.
- `max_crawl_delay_seconds` above 86400 and `max_retry_after_seconds` above
  604800 stop crawl-signer at startup. A huge value overflowed into a
  negative duration, which turned pacing off.
- A Transit signature is checked against the public key read at startup;
  one by another key is refused as `signing` instead of being sent.
- The directory and metrics servers close idle connections after two
  minutes and limit each read and write to 10 seconds.
- An expired robots.txt no longer makes requests wait up to 10 seconds
  when a good copy is cached: the copy decides while the fetch refreshes it.
- A signature is renewed in the background from 20 seconds before it
  expires, so requests no longer wait on the key at :20 and :50 of each
  minute. After a failure the key isn't called again for that authority,
  or for the directory, for 5 seconds.
- crawl-signer logs, with `log/slog`, when a key starts failing to sign
  and when it works again, when the gateway refuses a robots.txt fetch, and
  when it starts and stops.
- A request with a body but neither `Content-Length` nor
  `Transfer-Encoding`, as HTTP/2 allows, is refused as `body`: crawl-signer
  now also asks Envoy whether a body follows the headers.
- Hostnames with hyphens where UTS 46's registration check refuses them,
  such as `r3---sn-x.example` or `-a.example`, are accepted, as browsers
  accept them. They were refused as `target`.
- The documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`), IPv6 benchmarking
  (`2001:2::/48`) and `5f00::/16` are refused as `target`, as C3 says
  reserved ranges are.
- robots.txt rules match as RFC 9309 asks: paths and patterns are compared
  after percent-encoding normalisation, and the request path with dot
  segments resolved and repeated slashes merged. `/%70rivate`,
  `/pub/../private` and `//private` passed `Disallow: /private` before.
- A pattern with a lowercase escape or a non-ASCII character, such as
  `Disallow: /%c3%a4`, matched nothing, through a bug in grobotstxt v1.0.3
  that crawl-signer now repairs.
- A robots.txt redirect is followed only to another `/robots.txt`. Before,
  any site could redirect the fetch, which skips robots.txt and pacing, to
  any page on any host.
- The robots.txt cache held each origin's whole file, up to 500 KiB, while
  counting only its rules, so `robots_cache_bytes` didn't bound memory. Each
  entry now also counts its name and overhead.
- A group with more than 10,000 distinct rules disallows every path, and
  repeated rules count once, so a hostile robots.txt can't make each
  request cost seconds of CPU.
- A hostname DNS can't hold is refused as `target`: one with an empty label
  (`a..b`, or `a.xn--`, which IDNA empties), a label over 63 bytes or more
  than 253 bytes in all. Before, such a name had no stable cache key.

## [0.2.0] - 2026-11-27

### Changed

- With Transit, crawl-signer reads the key's public part at startup and
  refuses to start if its thumbprint isn't the configured `keyid`, or if
  Transit doesn't answer. The policy needs `read` on the key as well as
  `update` on `sign`.
- `ext_proc` must request the attribute
  `xds.listener_metadata.filter_metadata["crawl"]["internal"]` in place of
  `xds.listener_metadata`, as `examples/envoy.yaml` does.
- `Signature-Agent` is sent as a structured string, `"https://…"`, covered
  as `"signature-agent"`, by default. Cloudflare's verifier fails the
  dictionary form `sig1="https://…"` with `"signature-agent";key="sig1"`,
  which 0.1.0 sent. `signature_agent_form: "dictionary"` keeps it.
- The configuration changed; crawl-signer refuses to start with a 0.1.0
  file, and with any field it doesn't know:
  - `bao_socket`, `transit_key`, `key_version` and `keyid` move into
    `signing_key`: `{"keyid": …, "transit": {"address": "unix://<bao_socket>",
    "key": <transit_key>, "version": <key_version>}}`.
  - `robots_agent` is required, and must appear in `user_agent`. 0.1.0
    used a built-in product token.
  - `signature_agent` must be an `https://` URL with a host.
  - The Tailscale caller lookup is off unless `tailscale_whois` is `true`.
- The metrics `crawl_signer_transit_sign_total` and
  `crawl_signer_transit_sign_seconds` are now `crawl_signer_sign_total` and
  `crawl_signer_sign_seconds`.
- The dynamic metadata no longer has `key_version`; `keyid` identifies the
  key.
- Release assets are named `crawl-signer_<version>_linux_<arch>`, with
  `SHA256SUMS`, and each binary has a build provenance attestation.

### Added

- A private Ed25519 key as the signing key, from a file, an environment
  variable or the configuration, in the shape of Envoy's `DataSource`, as
  PEM PKCS #8 or JWK. Its `keyid` is computed as its RFC 7638 thumbprint.
- Transit over HTTP(S) as well as a Unix socket, on any mount, with an
  optional token, so OpenBao and Vault work with or without a local proxy.
- `examples/envoy.yaml`, and an end-to-end test that runs it with
  crawl-signer, OpenBao and an origin that verifies every signature.
- Fuzz tests, the security model in `SECURITY.md` with a test per
  guarantee, and documentation.
- The end-to-end test checks signatures and the key directory with
  Cloudflare's `web-bot-auth` and `http-signature-directory` crates, and
  runs against Vault as well as OpenBao. `docs/reference/compatibility.md`
  lists what stays stable and which versions are supported.
- `Crawl-delay` is applied per origin: a request that comes sooner than the
  delay after the last one let through is refused with `429 crawl-delay`
  and `Retry-After`. The delay is capped by the new
  `max_crawl_delay_seconds`, 60 by default. Each instance paces on its own.
- `directory_listen` serves the key directory at
  `/.well-known/http-message-signatures-directory`, signed with the signing
  key as Cloudflare requires, and re-signed before each signature expires.

### Fixed

- The Transit client follows no redirect and uses no proxy from the
  environment, so the token reaches only the configured address. Go copies
  `X-Vault-Token` to a redirect's target.
- crawl-signer's own robots.txt fetches are recognised as internal. Envoy
  sends `xds.listener_metadata` only as a text dump, never as the struct
  crawl-signer read, so the fetches were checked like a caller's request:
  logged as caller `unknown`, and a robots.txt redirected to another path
  on the same origin waited on itself until the fetch timed out.
- An IPv6 literal with a zone, such as `[2001:db8::1%eth0]`, is refused as
  `target`. 0.1.0 accepted it in the rules and refused it only when
  signing.

## [0.1.1] - 2026-11-26

### Fixed

- `x-forwarded-proto` is kept until the route is chosen. Without it, Envoy
  matched no route once crawl-signer cleared the route cache, and every
  allowed request was answered with a 404. The route config removes it
  before the request leaves.

## [0.1.0] - 2026-11-25

### Added

- An Envoy `ext_proc` server that refuses requests other than `GET` and
  `HEAD` without a body, to the scheme's default port, for a hostname or a
  public address.
- robots.txt (RFC 9309) for each origin, fetched through Envoy's internal
  listener and cached in memory.
- Web Bot Auth signatures with an OpenBao Transit key behind a local proxy.
- A header allowlist, and the gateway's own `User-Agent` and `From`.
- The caller's Tailscale node in Envoy's dynamic metadata, and Prometheus
  metrics.

[Unreleased]: https://github.com/matchory/crawl-signer/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/matchory/crawl-signer/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/matchory/crawl-signer/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/matchory/crawl-signer/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/matchory/crawl-signer/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/matchory/crawl-signer/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/matchory/crawl-signer/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/matchory/crawl-signer/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/matchory/crawl-signer/releases/tag/v0.1.0
