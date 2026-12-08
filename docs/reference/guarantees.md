# Guarantees

crawl-signer promises two things about every request it answers for. **Compliance**: what leaves the gateway follows
the origin's rules and is only a fetch. **Integrity**: what the origin sees is true, so the signature and the identity
headers name the gateway and nobody else. Each guarantee lists the [environment properties](#environment-properties)
it relies on, which you provide when you run it.

The guarantees hold with the default configuration. Two switches give parts of them up, for operators who apply them
elsewhere. [`skip_robots_txt`](config.md#skip_robots_txt) gives up C1 and the Crawl-delay part of C2; the pause on
`Retry-After` still holds. [`allow_internal_targets`](config.md#allow_internal_targets) gives up the refusal of
internal addresses in C3, which then rests on E3 alone.

A *caller* is a program that sends requests through the gateway. An *origin* is a site the gateway sends them to.

## Compliance

### C1: A path robots.txt disallows is not fetched

Relies on: E1, and E7 with a state file.

crawl-signer applies the group of the origin's robots.txt that names the configured product token, or the `*` group if
none does, as RFC 9309 and Google's parser select them. A `User-agent` line names the letters, `_` and `-` it starts
with, so `ExampleBot/1.0` and `ExampleBot2` both name `ExampleBot`. robots.txt is fetched for the scheme and authority
of each request, so `http://` and `https://`, and each host and port, have their own.

A path and the patterns are compared after RFC 9309's percent-encoding normalisation. An encoded unreserved character
is decoded, and other escapes get uppercase hex. A byte outside ASCII is encoded, and so is one a URI can't hold
unencoded, such as a space, a quote or a backtick. The request path is also resolved as an origin would: dot segments
are removed and repeated slashes merged. So `/%70rivate`, `/pub/../private` and `//private` all meet
`Disallow: /private`. A group with more than 10,000 distinct rules disallows every path.

- A 2xx answer's rules apply for its `Cache-Control: max-age`, held between 1 and 24 hours, or 24 hours without one.
- A `304` to a refetch that named the copy crawl-signer holds, by the `ETag` the origin itself gave with it, counts
  as a 2xx answer with the same rules, at that moment, until the file is 30 days old. A `304` to any other fetch is a
  failure. A 4xx to a refetch that named a copy decides nothing: the file is fetched.
- A 4xx answer other than 429 means there are no rules, for 24 hours.
- A 429, 5xx, a timeout or an unreachable origin is a failure. The last 2xx copy applies while it is at most 30 days
  old; without one, every path but `/robots.txt` is refused. The next fetch waits 5 minutes, doubling with each
  failure to at most an hour.
- A request whose origin has a 2xx copy at most 30 days old doesn't wait: the copy decides while a refetch runs.
  Without one, a request waits at most 10 seconds for the fetch, then is refused.

With [`state_file`](config.md#state_file), a copy outlasts a restart and keeps its times, so these limits count from
its fetch, not from the restart.

A change to an origin's robots.txt therefore applies once the cached copy has expired and been fetched again: at most
24 hours later, plus the fetch. An operator can have it [fetched again](config.md#refresh-robotstxt) sooner. Such a
fetch is whole, and one that fails leaves the copy from before to apply, as any failed fetch does.

### C2: Requests to an origin are at least its Crawl-delay apart, and pause when it asks

Relies on: E1, E6, E7 with a state file, and E8 and E9 with a pacing store.

crawl-signer reads `Crawl-delay` from the robots.txt group C1 applies, as seconds between requests, fractions allowed;
the largest value in the group counts. A missing, negative or unparsable value means no delay. RFC 9309 doesn't define
the field. The delay is capped at [`max_crawl_delay_seconds`](config.md#max_crawl_delay_seconds), 60 by default.

A request robots.txt allows, `/robots.txt` included, that comes less than the delay after the last request
crawl-signer let through to the same origin is refused with `429 crawl-delay` and `Retry-After` set to the seconds
left, rounded up. A refused request doesn't move the next slot. crawl-signer holds no request back, so it queues
nothing. crawl-signer's own robots.txt fetches (C4) aren't paced.

crawl-signer keeps the time of the last request it let through per origin, apart from the robots.txt cache. So a
request before robots.txt was fetched, such as the first `/robots.txt`, counts, and an origin dropped from the cache
keeps its pacing.

Without [`state_file`](config.md#state_file), the state is in memory, so crawl-signer doesn't know of the requests
before it started. It takes every origin to have had one at that moment: an origin's first request is refused as
`429 crawl-delay` until its delay has passed since crawl-signer started. This is the start-time rule. A `/robots.txt`
request to an origin whose robots.txt isn't cached has no known delay, so that first request waits for the cap. A
`Retry-After` hold doesn't outlast a restart: crawl-signer can't know which origins had one.

With `state_file`, holds outlast every restart. crawl-signer writes them to the file within 10 seconds of a change and
at shutdown, so a crash loses only the holds recorded after the last write. The last request per origin is written
only at a clean shutdown, after crawl-signer has stopped letting requests through, with when that run's start-time
rule began. After a clean restart, pacing continues where it stopped, a start-time rule still running included. A
run without the file between two with it is unknown to the second, whose origins that run sent a request to can then
be paced too early. After a crash, a start that failed, or without the file, the start-time rule applies to
every origin. After a clean restart under a higher `max_crawl_delay_seconds` than the file was written under, the
last requests in it apply, and the start-time rule applies to the origins absent from it: the lower cap had forgotten
them, though their last request can be within the higher one. A last request in the file that lies in the future is
taken as now, and a hold is capped at `max_retry_after_seconds` from the start.

With a [`pacing_store`](config.md#pacing_store), holds and slots are kept in Redis, and every instance that uses it
paces an origin as one: a request takes the origin's slot only if no instance has taken it within the delay, and a
hold one instance records refuses requests at all of them. When instances disagree on an origin's delay, the larger
applies. Restarting an instance changes nothing. A hold Redis doesn't take, because it fails or is slow, stays with
the instance that saw the origin's answer: that instance refuses the origin, and writes the hold once Redis answers
again; until then, the others don't know of it. When Redis loses its keys, the holds in it are gone, as after a
restart without a state file, and every instance applies the start-time rule from the moment it finds out, within a
second. A request in that second can go out before its delay has passed (E9).
A request crawl-signer can't ask Redis about is refused as `503 pacing`.

An origin that answers a request crawl-signer let through, its own robots.txt fetches included, with `429` or `503`
and `Retry-After` (seconds or an HTTP date) is held for that long, capped at
[`max_retry_after_seconds`](config.md#max_retry_after_seconds), an hour by default. Until then every request to it but
crawl-signer's own fetches is refused with `429 retry-after` and `Retry-After` set to the seconds left,
`skip_robots_txt` or not. The hold is checked before robots.txt, so a refused request starts no fetch of an expired
robots.txt either, and a robots.txt fetch [an operator asks for](config.md#refresh-robotstxt) is refused too. A shorter
`Retry-After` doesn't end a longer hold.

### C3: Only a fetch leaves: GET or HEAD without a body, to a public host on the scheme's default port

Relies on: E1, E3.

The bot crawls the public web, so crawl-signer refuses:

- any method but `GET` and `HEAD` (`405 method`);
- a request with `Transfer-Encoding`, a `Content-Length` other than `0`, or a body Envoy says follows the headers,
  as an HTTP/2 request may send without either (`413 body`);
- a port other than 443 for https or 80 for http (`403 port`);
- a scheme header ([`scheme_header`](config.md#scheme_header), `X-Crawl-Scheme` by default) other than one `http` or
  `https` (`403 scheme`);
- an authority with user information, an IPv6 zone, a character outside letters, digits, `-` and `.`, or a hostname
  DNS can't hold: an empty label, a label over 63 bytes or more than 253 in all (`403 target`);
- `localhost` and its subdomains, and a literal address in a private, loopback, link-local, shared, benchmarking,
  documentation, multicast or reserved range, including IPv4 written as one number, in hex or octal, or embedded in IPv6
  (IPv4-mapped, IPv4-compatible, NAT64, 6to4 and Teredo) (`403 target`).

crawl-signer sees names, not the addresses they resolve to. Stopping a hostname that resolves to an internal address
is left to the firewall (E3).

### C4: Only Envoy's configuration can exempt a request from robots.txt

Relies on: E1, E2.

crawl-signer skips robots.txt only for a request whose listener metadata has `crawl.internal = true`: its own
robots.txt fetches, which would otherwise wait on themselves. No header or attribute a caller sends can set it, and a
request without the attribute is checked. A fetch follows a redirect only to another `/robots.txt`, without a query,
so no origin can turn the exemption into a fetch of a page it chooses.

## Integrity

### I1: Nothing reaches an origin unchecked or unsigned

Relies on: E1.

Envoy forwards a request only after crawl-signer has answered for it, and crawl-signer lets a request through only
after the rules (C3) and robots.txt (C1) allowed it and it has a signature for it. When it can't decide, it refuses:

- no unexpired signature for the authority is cached, and the signing key gives none within 2 seconds, or failed less
  than 5 seconds ago for this authority, or less than a second ago for any: `503 signing`;
- robots.txt can't be fetched and no usable copy is cached: `503 robots-unavailable`;
- crawl-signer itself doesn't answer: Envoy refuses the request (E1).

Plain http is chosen only by the scheme header set to `http`. Envoy's route chooses the cluster by the same header
before crawl-signer runs, and crawl-signer accepts no value a route could read differently, so a request leaves over
the scheme crawl-signer checked and signed for (E1).

### I2: The identity a request carries is always the gateway's

Relies on: E1.

`User-Agent`, `Signature-Agent`, `Signature-Input` and `Signature` are always the gateway's own, and so is `From`: the
configured one, or none, so a request never names someone else. A caller's copies of these headers are replaced, or
removed when no `From` is configured, never passed on. crawl-signer changes no other header; Web Bot Auth doesn't
limit what a bot may ask for.

### I3: A signature covers exactly the request it goes with, as far as configured, and names its key

Relies on: E4.

The signature covers `@authority` as Envoy forwards it, lowercased and without the scheme's default port, the
components [`signature_components`](config.md#signature_components) adds, with the values the origin receives, and
the `Signature-Agent` header. In the [dictionary form](config.md#signature_agent_form) it covers the member `sig1` of
that header, the one crawl-signer sets, and no member added on the way. A byte outside visible ASCII in the
authority or the path refuses the request, so a caller can't add a line to the signed text.

A signature that adds no component and no [nonce](config.md#signature_nonce) is created on a 30-second boundary and
expires 60 seconds after it. It is renewed
in the background from 20 seconds before it expires, and a request waits for the renewal from 10 seconds before, so
a request leaves with a signature valid for at least 10 more seconds. While the key fails to sign, the cached
signature is still sent until it expires, with less time left, as I1 says. A signature that adds either covers one
request: it is created when the request is decided, expires 60 seconds later, and is never cached, so while the key
fails to sign, such requests are refused.

The `keyid` is the signing key's RFC 7638 thumbprint. For a private key crawl-signer computes it; a Transit key's
public part is read from Transit at startup and on a [reload](config.md#reload). A configured `keyid` that differs
from the thumbprint stops crawl-signer at startup, and a reload with one keeps the running key, so the signatures and
the published key directory can't name different keys.

### I4: The key directory signs nothing a requester chooses

Relies on: E4.

The directory listener answers only `GET` and `HEAD` for `/.well-known/http-message-signatures-directory`. Its
signature covers the authority of `signature_agent` and the digest of a body crawl-signer builds from the public key;
nothing in the request goes into it. The tag `http-message-signatures-directory` keeps it from passing as a request
signature, which carries `web-bot-auth`. A copy of the directory under another authority doesn't verify.

The directory lists the signing key and the `published_keys`, and carries one signature per key, each with its own
`keyid`. Requests are signed only with the signing key. crawl-signer signs the directory at most once per 50 minutes.
While a key fails, it tries again at most once per 5 seconds. Requests to the listener therefore can't make it call a
key more often. A signature is valid for an hour; without one, the listener answers `503`.

### I5: Every verdict carries its reasons

Relies on: E1.

Every answer carries Envoy dynamic metadata in the `crawl` namespace: the verdict (`ok` or the refusal's reason), the
robots.txt outcome and the `keyid`. Every verdict increments `crawl_signer_requests_total`. Envoy records who sent a
request, from the connection (E1).

## Environment properties

| ID | Property | Ensured by |
| --- | --- | --- |
| E1 | Envoy runs with an equivalent of `examples/envoy.yaml`: `ext_proc` with `failure_mode_allow: false` before the forward proxy, routes that choose the plain-http cluster by the scheme header crawl-signer reads, `crawl.internal` listener metadata only on the internal listener, and an access log with the caller's address and the `crawl` metadata | operator; [`-check-envoy`](envoy-interface.md#check-a-running-envoy) checks a running Envoy |
| E2 | Only crawl-signer can connect to Envoy's internal listener, and only Envoy and the operator to crawl-signer's socket and its [admin listener](config.md#admin_listen) | operator, file permissions, the listener's address |
| E3 | The host's firewall stops Envoy from connecting to internal addresses, and stops everything but Envoy from sending from the gateway's published addresses | operator; `examples/firewall.nft` has the first part |
| E4 | Only crawl-signer can read the private key, or use the Transit key, and only to sign and to read its public part | operator, OpenBao or Vault policy |
| E5 | Only intended callers can reach the callers' listener | operator |
| E6 | One crawl-signer instance answers for the requests to an origin, or every instance that does uses the same pacing store; without one, each instance paces only what it lets through | operator; with several gateways, `examples/front-envoy.yaml` or a [`pacing_store`](config.md#pacing_store) |
| E7 | Only crawl-signer can write its [state files](config.md#state_file), the lockfiles beside them and their directory | operator, file permissions |
| E8 | Only crawl-signer can write the keys under the pacing store's [`key_prefix`](config.md#pacing_store) | operator, a Redis ACL |
| E9 | The pacing store keeps what crawl-signer writes, or loses all of it at once | operator, Redis persistence and replication |

E5 is about cost and about who may speak under your bot's name: any caller gets only what the guarantees allow.

E7 matters only with `state_file`. Whoever can write the directory can put a file of their own in place of a state
file. At the next start, crawl-signer would take up its holds, pacing and robots.txt rules, so that file could lift a
pause, a delay or a `Disallow`.

E8 and E9 matter only with a pacing store. Whoever can write its keys can delete a hold or a slot, which lifts a pause
or a delay at once. A Redis that loses some keys but keeps the epoch key gives no sign of it: a replica promoted
before it had every write, an `appendfsync everysec` that lost its last second, or a `volatile-*` eviction policy
that removed keys with an expiry. The slots and holds it lost are gone without the start-time rule. A Redis that loses
everything, as a restart without persistence does, is found out within a second.

## What crawl-signer leaves to others

- **Which headers a caller may pass on.** crawl-signer sets the identity and leaves every other header as the caller
  sent it. Keeping cookies, credentials and traces from origins is the route config's job: the list in
  `examples/envoy.yaml` names common ones, not every header a caller uses.
- **The request rate beyond Crawl-delay and Retry-After.** Without them, or above what they allow, crawl-signer doesn't
  limit request rates; the caller's scheduler must. Where E6 doesn't hold, n instances let n requests through per
  delay.
- **Replayed signatures.** Web Bot Auth signatures cover the authority, not the path, and carry no nonce, so whoever
  sees a request can send another to the same host until the signature expires, at most 60 seconds later. Origins see
  such requests come from the replayer's address, not the gateway's.
- **A hostname that resolves to an internal address**, where E3 doesn't hold.
- **Anyone who can read the private key or use the Transit key**, where E4 doesn't hold. They can sign as the gateway
  from anywhere.
- **A robots.txt change** during the cache lifetime C1 describes.
