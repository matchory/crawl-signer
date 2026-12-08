# robots.txt

crawl-signer checks every request against the origin's robots.txt before it is signed, so a crawler that forgets to,
or gets it wrong, can't fetch a disallowed path under your bot's name. This page explains the choices behind the
check. The numbers are in [the guarantees](../reference/guarantees.md#c1-a-path-robotstxt-disallows-is-not-fetched).

## Which rules apply

robots.txt is per origin: `https://example.com`, `http://example.com` and `https://www.example.com:8443` each have
their own. crawl-signer parses the file with [grobotstxt](https://github.com/jimsmart/grobotstxt), a Go port of
Google's parser, and keeps the rules of one group:

- the group that names your [`robots_agent`](../reference/config.md#robots_agent), matched without case against the
  part of the `User-agent` line before the first character that can't be in a product token, which RFC 9309 makes of
  letters, `_` and `-`. So `User-agent: ExampleBot/2.1` and `User-agent: ExampleBot2` name `ExampleBot`, as in
  Google's parser; grobotstxt alone would read the second as another bot;
- otherwise the `*` group.

Of the rules in that group, the longest matching pattern decides, and `Allow` wins a tie, as RFC 9309 specifies.
Patterns support `*` and `$`. Paths and patterns are compared after percent-encoding normalisation, and the request
path as the origin resolves it, so `/%70rivate` and `/pub/../private` meet `Disallow: /private`. Like Google's
parser, crawl-signer accepts common misspellings such as `Disalow`, and reads the first 500 KiB of a file, dropping
the line that limit cuts.

`/robots.txt` itself is always allowed, so a crawler can read the file.

## When the file can't be read

RFC 9309 says what an answer means:

| Answer | crawl-signer |
| --- | --- |
| 2xx | Applies the rules |
| 4xx other than 429 | There are no rules: everything is allowed |
| 429, 5xx, timeout, no connection | The origin is unreachable: everything is disallowed |

The second row follows the RFC and Google, and has a cost. A site whose firewall answers your bot's robots.txt fetch
with `403` is read as a site without rules, for 24 hours. crawl-signer can't tell the two apart; your crawlers see the
same `403` on the pages and can stop there.

The last row would make a short outage of an origin's robots.txt stop all crawling of it. So the last good copy
keeps applying while fetches fail, for up to 30 days. A failed fetch is retried after 5 minutes, then 10, 20, 40, and
every hour after that, rather than on every request.

A redirect is followed up to five times, to any host, as RFC 9309 allows, but only to a `/robots.txt` without a
query; the rules then apply to the original origin. A fetch skips robots.txt and pacing, so a redirect anywhere else
would let a site send your bot, signed, to a page of its choosing. Such a redirect counts as unreachable.

## How long a copy is used

A copy is used for its `Cache-Control: max-age`, held between 1 and 24 hours, or for 24 hours without one. RFC 9309
asks crawlers not to use a copy for longer than 24 hours.

When a copy expires, the next request starts a fetch and is still decided by that copy, if it came from a 2xx answer
at most 30 days ago; the fetched copy applies from the request after. Only a request whose origin has no such copy
waits for the fetch, at most 10 seconds. Then it is refused with `503`. The fetch carries on for up to 30 seconds and
fills the cache for the next request. Concurrent requests for the same origin share one fetch, and at most 256 fetches
run at once; a fetch that waits for one is crawl-signer's congestion, not the origin's failure, so it doesn't count as
one. `crawl_signer_robots_fetches_in_flight` shows how many run.

A fetch of a robots.txt crawl-signer already holds is conditional, when the origin gave an `ETag` with it.
crawl-signer sends that back as `If-None-Match`, and an origin whose file hasn't changed answers `304` without
sending it again. crawl-signer then keeps the rules, counts them as fetched at that moment, and starts a new
`max-age`: the one the `304` carries, or else the file's own.

A `304` saves a download, and crawl-signer doesn't let it decide more than that:

- Only the `ETag` counts, not `Last-Modified`. A file replaced by an older one keeps its newer date's `304`, and its
  old rules with it.
- The `ETag` is the origin's own. One from behind a redirect is neither kept nor sent, since the redirect can point
  elsewhere next time, so a redirected robots.txt is always fetched whole.
- A `304` to a fetch that named no copy is an error on the origin's side and counts as a failed fetch.
- A 4xx to a conditional fetch, such as `412`, doesn't mean "no robots.txt". crawl-signer fetches the file to find
  out.
- A copy confirmed by `304`s alone is fetched whole once its file is 30 days old.

## Crawl-delay

`Crawl-delay` isn't in RFC 9309, but sites use it to ask for fewer requests. crawl-signer reads it from the same group
as the rules, as seconds between requests, the way Bing and Yandex do. It caps the value at
[`max_crawl_delay_seconds`](../reference/config.md#max_crawl_delay_seconds).

crawl-signer keeps, per origin, the time the next request may go. A request that comes earlier is refused with
`429 crawl-delay` and `Retry-After`, instead of waiting in crawl-signer. Holding requests would be a queue with no
bound, and Envoy gives up on crawl-signer after `message_timeout` anyway, 15 seconds in the example. Your scheduler
already handles `429`, and knows better than crawl-signer which request to send next. A refused request doesn't
take a slot, so retrying early doesn't push the next one back.

crawl-signer keeps the time of the last request per origin, apart from the cached rules: the first `/robots.txt`
request counts before the delay is known, and an origin dropped from the cache keeps its pacing. Origins quiet for
longer than the cap are forgotten. Each instance keeps its own times, unless the instances share a
[pacing store](../reference/config.md#pacing_store): the [limitations](limitations.md#rates-and-crawl-delay) say what
follows. Without a state file they are only in memory,
and after a restart crawl-signer takes each origin's last request to have been when it started, so the first one
waits for the delay. If that one is for
`/robots.txt` and the delay isn't known yet, it waits for the cap. A [`state_file`](../reference/config.md#state_file)
keeps the times across a clean restart: [Restarts](limitations.md#restarts) says when they are restored.

A site can also ask for a pause in the moment: a `429` or `503` with `Retry-After`. crawl-signer holds the origin for
that long, at most [`max_retry_after_seconds`](../reference/config.md#max_retry_after_seconds), and refuses requests
to it the same way, as `429 retry-after`. It does so before it looks at robots.txt, so a paused origin isn't asked for
its robots.txt either. One caller's `429` pauses every caller, since the site sees one bot.

## How the fetch leaves

crawl-signer doesn't fetch robots.txt itself. It sends the request to Envoy's
[internal listener](../reference/envoy-interface.md#the-internal-listener), so the fetch is signed and leaves from the
same addresses as your crawl. Origins see one bot, not a crawler and a separate robots.txt fetcher.

## Memory

Rules are kept parsed, not as files, in a least-recently-used cache bounded by
[`robots_cache_bytes`](../reference/config.md#robots_cache_bytes). An origin dropped from the cache is fetched again
when next needed. `crawl_signer_robots_cache_bytes` shows how close the cache is to its bound.
