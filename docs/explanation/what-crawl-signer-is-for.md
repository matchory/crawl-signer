# What crawl-signer is for

crawl-signer is for teams that run their own crawler and want sites to be able to tell it is theirs. It puts one
gateway in front of your crawlers. The gateway signs every request as your bot, and refuses the requests a
well-behaved bot wouldn't send.

## The problem

A site that wants to treat bots differently has to know which bot is asking. It has had two main signals, and both
are weak:

- **The `User-Agent` header.** Anyone can send any value, so a site can't trust it.
- **The source address.** A site can keep a list of the addresses a bot publishes. The list goes stale when you
  change providers or regions, and it says nothing when you share addresses with others.

A site that can't tell bots apart can only treat them alike, so a crawler that follows the rules is blocked with
the ones that don't.

## Web Bot Auth

[Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) is the IETF's answer: a bot signs its requests,
and a site checks the signature. It works like this:

1. You create a key pair and publish the public key at a well-known path on a site you control. That page is your
   *key directory*.
2. Every request your bot sends carries a signature made with the private key, and a `Signature-Agent` header that
   names the site with your key directory. The signature is an HTTP message signature, as
   [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) defines it.
3. A site, or the network in front of it, fetches your key directory and checks the signature. If it verifies, the
   request came from whoever holds your private key, whatever address it came from.

Cloudflare verifies these signatures for the sites behind it, and lets a bot operator register a key directory.
[Signatures](signatures.md) describes exactly what crawl-signer signs.

## Why a gateway

You could sign in each crawler. Then every crawler process holds the private key, and each one has to get the
rest right by itself: robots.txt, the `User-Agent`, which targets are off limits.

With a gateway, the crawlers send plain HTTP requests through one place, and that place does it for all of them:

- **The key stays out of the crawlers.** Only crawl-signer can sign, or ask OpenBao or Vault to. A crawler that is
  compromised can send requests through the gateway, but can't take the key with it.
- **One identity.** Every request leaves with the same `User-Agent` and signature, from the gateway's addresses. A
  crawler can't send as someone else.
- **The rules are applied once.** robots.txt, `Crawl-delay`, `Retry-After` and the refusal of internal addresses
  are checked for every request, whatever library or language the crawler uses.
- **There is a record.** Every request and the reason it was let through or refused is in Envoy's access log.

crawl-signer does this as an external processor for [Envoy](https://www.envoyproxy.io), which does the proxying.
[How a request flows](how-a-request-flows.md) shows the two working together, and
[Guarantees](../reference/guarantees.md) says exactly what the gateway promises.

## What you need

- Crawlers that can send their requests through an HTTP proxy.
- A Linux host, or a Kubernetes cluster, for Envoy and crawl-signer.
- A site under your control for the key directory, such as `https://bot.example.com`.

## When it's the wrong tool

- **Your crawler is a browser.** Headless browsers open encrypted tunnels the gateway can't see into, so it can't
  sign their requests. [Limitations](limitations.md#https-urls-and-browsers) explains why.
- **You need more than fetching pages.** The gateway lets through `GET` and `HEAD` without a body, and nothing
  else.
- **You want a crawler.** crawl-signer doesn't schedule, queue, retry or store anything. It answers for one request
  at a time.
- **You expect a signature to open doors.** A signature says who is asking. Whether to answer is still the site's
  decision.

[Getting started](../getting-started.md) ends with a signed request through a gateway on your own machine.
