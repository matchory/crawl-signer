# Compatibility

From 1.0, crawl-signer follows [semantic versioning](https://semver.org/spec/v2.0.0.html). You can upgrade within a
major version without changing your configuration, Envoy's configuration, your dashboards or the callers that read
the gateway's refusals. A change that would break what this page lists comes only in a new major version, under
"Changed" or "Removed" in [CHANGELOG.md](../../CHANGELOG.md). Before 1.0, a minor release can break it, and the
changelog says so.

## What stays the same within a major version

| Interface | What holds |
| --- | --- |
| [Configuration](config.md) | Field names, types, defaults and the values each accepts. A new field is optional, and its default keeps today's behaviour |
| [Refusals](envoy-interface.md#a-request-it-refuses) | Each reason keeps its status. The [refusal header](config.md#refusal_header) names the reason; a `crawl-delay` or `retry-after` refusal carries `Retry-After`. A release may add a reason |
| [Header mutations](envoy-interface.md#a-request-it-lets-through) | The headers crawl-signer sets and removes on a request it lets through |
| [Dynamic metadata](envoy-interface.md#dynamic-metadata) | The namespace `crawl`, its keys and their values. A release may add a key |
| Internal listener | crawl-signer skips robots.txt only for listener metadata `crawl.internal = true` |
| [Metrics](metrics.md) | Names, types and labels. A release may add a metric or a label value |
| Signatures | The covered components, parameters and their order, [while verifiers accept them](#what-can-change-in-any-release) |
| Key directory | The path, body and signature that [`directory_listen`](config.md#directory_listen) serves |
| Guarantees | The compliance guarantees C1 to C4 and the integrity guarantees I1 to I5 in [Guarantees](guarantees.md). A release may add one or strengthen one, never weaken or remove one. [Their durations and limits](#what-can-change-in-any-release) aren't part of this |
| Release files | The binary names, `SHA256SUMS`, the container image `ghcr.io/matchory/crawl-signer:<version>` and the build provenance attestations that [Verify a release](../guides/verify-a-release.md) checks |

## What can change in any release

- **A request that used to go through can be refused.** When a release closes a way past the guarantees, it refuses
  those requests at once and lists the change under "Security" in the changelog. crawl-signer fails closed, and
  waiting for a major version would leave the gap open.
- **A request that used to be refused can go through,** when a release fixes a refusal the guarantees didn't call for.
- **The signature format, when verifiers require another.** Web Bot Auth is an IETF draft, and crawl-signer signs
  what verifiers accept today: [Signatures](../explanation/signatures.md#the-signature-agent-form) says which form.
  When a verifier stops accepting it, a minor release changes the `Signature-Agent` form, the covered components or
  the parameters, and lists the change under "Changed". A signature no origin verifies would keep the promise and
  lose its purpose.
- **A duration or limit the guarantees name,** such as how long crawl-signer waits for a robots.txt fetch, how often
  it retries one, or how many run at once. They say how this release keeps a guarantee. A release can change one
  where the guarantee still holds, and lists it under "Changed". The lifetimes RFC 9309 sets, and the validity of a
  signature, change only as the row above says.
- **Log messages.** Read them, but don't match on their exact text.
- **The Go packages.** Everything under `internal/` is crawl-signer's own code, not a library.
- **The Go toolchain and dependencies** a release is built with. Each release's checksums are its own.

## Supported versions

| | Supported |
| --- | --- |
| Envoy | The minor versions the end-to-end test runs on: 1.39 and 1.40 |
| OpenBao | 2.7, the version the end-to-end test runs |
| Vault | 2.2, the version the end-to-end test runs |
| Platforms | Linux on amd64 and arm64 |
| Web Bot Auth | `Signature-Agent` as the structured string of [draft-meunier-http-message-signatures-directory-03](https://datatracker.ietf.org/doc/draft-meunier-http-message-signatures-directory/03/), not the dictionary form of later drafts; the end-to-end test checks it with Cloudflare's [`web-bot-auth`](https://crates.io/crates/web-bot-auth) 0.8 and the directory with [`http-signature-directory`](https://crates.io/crates/http-signature-directory) 0.8 |

crawl-signer uses only Envoy's `ext_proc` API and Transit's `sign` and key-read endpoints. Other versions aren't
tested.
