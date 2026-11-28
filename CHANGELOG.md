# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Cooldowns. When an origin answers a signed request with `401`, `402`,
  `403` or `451`, or with `cf-mitigated: challenge` whatever the status,
  crawl-signer adds `Egress-Cooldown: until=<RFC 3339>; scope=domain;
  domain=<d>` to the response. A `robots` refusal carries `Egress-Cooldown:
  until=<RFC 3339>; scope=path; host=<h>; path=<prefix>`, or domain scope
  when the rule has `*` or `$`. `until` is 14 to 28 days ahead, drawn per
  denial. The domain is the registrable domain by the Public Suffix List,
  private section included, or the host and the first path segment when the
  host is itself a public suffix.
- The dynamic metadata has `cooldown_until`, `cooldown_scope`,
  `cooldown_domain` and `cooldown_path` when a cooldown is declared.
- `ext_proc` must send response headers (`response_header_mode: SEND`), as
  `examples/envoy.yaml` does. A response crawl-signer can't handle passes
  through unchanged.

### Changed

- The configuration has three new required fields; crawl-signer refuses to
  start with a 0.2.0 file:
  - `scheme_header`: the request header the upstream scheme is read from,
    `http` or `https` exactly, https without it. It replaces
    `X-Crawl-Scheme`. crawl-signer sends it with its own robots.txt fetches
    of a plain-http origin.
  - `refusal_header`: the header that carries a refusal's reason, in place
    of the fixed `X-Crawl-Gateway-Refusal`.
  - `public_suffix_list`: the path of a Public Suffix List file, re-read
    when it changes.
- `X-Crawl-Upstream` is gone. Envoy's routes choose the plain-http cluster by
  the scheme header, before crawl-signer runs, and crawl-signer no longer
  clears the route cache.
- `X-Crawl-Scheme: https` was refused; the scheme header accepts `https`.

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
- `x-forwarded-proto` is kept until the route is chosen. Without it, Envoy
  matched no route once crawl-signer cleared the route cache, and every
  allowed request was answered with a 404.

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

[Unreleased]: https://github.com/matchory/crawl-signer/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/matchory/crawl-signer/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/matchory/crawl-signer/releases/tag/v0.1.0
