# Signatures

Every request crawl-signer lets through carries a [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/)
signature: an [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP message signature with an Ed25519 key, which
an origin checks against the public key in your key directory. A `User-Agent` can be copied by anyone; a signature
only by whoever holds the key.

## What is signed

```text
Signature-Agent: sig1="https://bot.example.com"
Signature-Input: sig1=("@authority" "signature-agent";key="sig1");created=1795425000;expires=1795425060;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";tag="web-bot-auth"
Signature: sig1=:<64 bytes, base64>:
```

By default the signature covers two components, the ones Web Bot Auth requires:

- `@authority`: the host, and the port if it isn't the scheme's default, lowercased. It's the authority Envoy
  forwards, so the origin computes the same value. A trailing dot stays, because Envoy forwards it.
- `signature-agent`: the URL where the origin finds your key directory.

The parameters are `created` and `expires` (Unix seconds), `keyid` (the key's
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint), `alg="ed25519"` and `tag="web-bot-auth"`.

Without more, the path, the query and the method are not covered. A signature says that this bot sent a request to
this host within this minute, not which request. Whoever sees it, such as the origin, can send other requests to that
host with it until it expires.

### Narrowing a signature

The Web Bot Auth draft recommends that a signer who wants to narrow a signature cover more of the request. With
[`signature_components`](../reference/config.md#signature_components) crawl-signer adds any of `@method`, `@path`,
`@query` and `@target-uri`, and with [`signature_nonce`](../reference/config.md#signature_nonce) a `nonce` parameter:

```text
Signature-Input: sig1=("@authority" "@method" "@path" "@query" "signature-agent";key="sig1");created=1795425007;expires=1795425067;nonce="Vb4u…";keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";tag="web-bot-auth"
```

- `@path` and `@query`, or `@target-uri`, tie the signature to one URL. A copy of it works for no other.
- `@method` ties it to `GET` or `HEAD`. crawl-signer sends nothing else, so it adds little.
- A nonce lets a verifier that remembers the nonces it saw refuse a signature sent twice. The drafts leave to the
  verifier whether it does.

Each of these makes the signature good for one request, so crawl-signer signs each request on its own and caches
nothing: `created` is the moment of the request. With a local key that costs microseconds; with Transit it is a
round trip to OpenBao or Vault per request. The values are what crawl-signer sees, which is what the origin receives
as long as Envoy changes neither the path nor the host after `ext_proc`.

## The Signature-Agent form

The Web Bot Auth drafts changed how `Signature-Agent` is written:

- draft-meunier-http-message-signatures-directory-03 makes it a structured string, `"https://bot.example.com"`,
  covered as `"signature-agent"`;
- later drafts make it a dictionary, `sig1="https://bot.example.com"`, covered as
  `"signature-agent";key="sig1"`, so one request can name several agents. The working group's
  [draft-ietf-webbotauth-httpsig-protocol-01](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/01/)
  requires a signer to send this form, and lets a verifier still accept the string.

A request carries one form or the other, and a verifier need not accept both. Cloudflare's verifier
[implements the first](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) and fails
a request in the dictionary form, or with any `key` parameter. A verifier that follows the later drafts expects the
dictionary. No request satisfies both.

crawl-signer sends the dictionary form, which the working group's draft requires, unless you set
[`signature_agent_form`](../reference/config.md#signature_agent_form) to `string`, for a verifier of the first form
such as Cloudflare's. If you register with
verifiers that differ, name the origins behind the other one in
[`signature_agent_form_by_host`](../reference/config.md#signature_agent_form_by_host). crawl-signer can't tell which
verifier an origin uses, so you have to keep that list yourself.

## Caching

Signing costs a call to the signing key: nothing for a local key, a round trip to OpenBao or Vault for Transit. So,
unless a signature [covers more](#narrowing-a-signature), crawl-signer signs once per authority and time window, and
reuses the signature:

- `created` is the current time rounded down to a multiple of 30 seconds, and `expires` is 60 seconds later;
- from 20 seconds before it expires, a cached signature is renewed in the background while it is still sent; from 10
  seconds before, a request waits for the renewal.

Every request therefore leaves with a signature that is valid for at least 10 more seconds, and has at most 30
seconds of clock difference to absorb. Requests don't wait on the key while a signature is cached, and concurrent
requests for the same authority share one call to it.

When the key can't be reached, crawl-signer reuses the cached signature for as long as it hasn't expired, then refuses
with `signing`. After a failure it waits 5 seconds before calling the key again for that authority, so an outage costs
one call per authority every 5 seconds, not one per request. Every call asks the same key, so a failed one also pauses
the key for all authorities: for a second no call is made, then one at a time until one succeeds. Meanwhile an
authority without a cached signature is refused at once, where it would otherwise wait up to 2 seconds for its own
call to fail. A crawl of many new hosts then adds no load to a key that is down. crawl-signer logs a warning when
signing starts to fail and a line when it works again. At most 64 calls to Transit run at once; the rest wait for a
connection within their 2 seconds, so a slow Transit isn't sent more the slower it gets. A Transit outage shorter than
about 20 seconds goes unnoticed by most authorities. A signature that covers more is never cached, so one failed call
refuses every such request as `signing` for that second, and for as long as the call that tests the key again takes,
up to 2 seconds.

## The key ID

Web Bot Auth identifies a key by its JWK thumbprint, so the same key always has the same `keyid`, and a verifier can
look it up in your directory. For a private key, crawl-signer computes it at startup and logs it:

```text
<time> INFO crawl-signer started version=v1.3.0 listen=/run/crawl-signer/grpc.sock keyid=poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U
```

With Transit you compute the thumbprint once and configure it, and crawl-signer checks it against the public part it
reads from Transit at startup: [Choose a signing key](../guides/choose-a-signing-key.md#a-transit-key) shows how.

## Two forms of an authority

crawl-signer keeps two forms of each authority:

- the *canonical* form, for its caches: lowercase, internationalised names in their ASCII form, no trailing dot, no
  default port, IPv6 in its shortest form. `Example.COM.`, `example.com:443` and `example.com` share one robots.txt
  entry and one signature;
- the *signature* form, for `@authority`: what Envoy sends upstream, which keeps a trailing dot.

A cached signature is found by the signature form, so `example.com.` and `example.com` get separate signatures, each
valid for what the origin receives.
