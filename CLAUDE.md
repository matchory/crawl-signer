# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

An Envoy `ext_proc` server for a crawl gateway: Envoy asks it about every request; it enforces static rules and
robots.txt and signs what it lets through with Web Bot Auth (RFC 9421, Ed25519). It is public, generic software:
nothing in code, docs or tests may name a particular organisation, crawler or deployment.

Read [docs/reference/guarantees.md](docs/reference/guarantees.md) before changing what is refused, signed or
forwarded: crawl-signer guarantees rule compliance (C1 to C4) and integrity (I1 to I5).

## Commands

```bash
make test    # unit tests, race detector on (gotestsum, pinned in go.mod's tool block)
make lint    # golangci-lint, the version ci.yml pins
make vuln    # govulncheck
make build   # release-flag build into bin/crawl-signer_linux_<arch>
make e2e     # Envoy + crawl-signer + OpenBao + verifying origin in Docker; Linux or macOS
make e2e-kubernetes  # examples/kubernetes.yaml on a kind cluster (or KUBE_CONTEXT=<existing one>)
```

```bash
go test ./internal/robots/ -run TestTTL                 # one package, one group
go test -v -run TestEveryGuaranteeIsGuarded .           # which tests guard each C<n> and I<n>
go test -run='^$' -fuzz='^FuzzCheck$' -fuzztime=30s ./internal/rules/
golangci-lint fmt                                       # format (gofumpt, gci, golines)
ENVOY_VERSION=1.39.6 test/e2e/run.sh                    # e2e against another Envoy
```

Run the tests a change touches while working. CI runs everything, including super-linter for Markdown, YAML, shell
and Actions (`shellcheck`, `shfmt`, `actionlint`, `zizmor` locally).

## Layout

| Package | Holds |
| --- | --- |
| `internal/rules` | Static request rules; standard library only |
| `internal/robots` | robots.txt parsing (grobotstxt), the per-origin cache, the fetcher through Envoy's internal listener, and the Crawl-delay `Pacer` |
| `internal/authority` | The canonical authority that keys the caches, and the `@authority` a signature covers |
| `internal/redispacer` | The pacing store in Redis: holds and Crawl-delay slots that several instances share, as Lua scripts |
| `internal/sign` | Signature bases (`Params`), the `Window` that caches and refreshes signatures, and the `Backend`s: `LocalKey` and `Transit` |
| `internal/directory` | The signed key directory `directory_listen` serves |
| `internal/extproc` | The ext_proc server: one verdict per request, header mutation, dynamic metadata |
| `internal/envoycheck` | `-check-envoy`: Envoy's `/config_dump` against E1; standard library only |
| `internal/metrics` | Prometheus metrics, as decorators around the fetcher and the backend |
| `internal/config` | The JSON config; `DataSource` mirrors Envoy's (filename / environment_variable / inline_string) |
| `cmd/crawl-signer` | Wiring; `signingBackend` picks the key and resolves the keyid |
| `test/e2e` | `run.sh`, `compose.yaml`, and `origin/`, which verifies signatures with another RFC 9421 library than crawl-signer's code |

## Request flow

`extproc.Server.requestHeaders`: internal listener (listener metadata `crawl.internal`) → scheme
(`scheme_header`, which Envoy routes by too) → `rules.Check` → `Pacer.Held` (skipped for internal; before
robots.txt, so a held origin gets no fetch) → `robots.Check` (skipped for internal) → `signer.Headers` →
`Pacer.Pace` (skipped for internal; last, so only a request that goes out takes the slot) →
`mutation` (set the identity headers, touch nothing else: Envoy's route removes private headers), without
`ClearRouteCache`. Any refusal is an
`ImmediateResponse` with `<refusal_header>: <reason>`; the reason is also the `verdict` metadata and metric label.

## Rules that are easy to break

- Fail closed. Anything crawl-signer can't decide on is refused.
- Don't clear the route cache, and don't remove headers beyond a caller's `From`: a route may match them, and Envoy
  matches no route without `x-forwarded-proto`. The end-to-end test catches this; unit tests don't.
- Two authority forms (`internal/authority`): `Canonical` keys the caches; `Signature` is
  `@authority` and keeps a trailing dot, because Envoy forwards it as received.
- `Signature-Agent` defaults to the structured-string form (`"https://…"`, no `key` parameter): Cloudflare fails the
  dictionary form of later drafts. `signature_agent_form` and `signature_agent_form_by_host` choose the dictionary.
- A local key's keyid is its RFC 7638 thumbprint; a configured keyid that differs stops startup.
- robots.txt fetches run on their own contexts and timeouts, so a caller giving up never poisons a cache. Time is
  injected (`now func() time.Time`); timeouts tests shorten are package variables.
- A test that proves a guarantee carries `// Guards: C<n>` or `I<n>` (Go), or `# Guards: …` before a `check` block
  (end-to-end). `guarantees_test.go` fails if a guarantee has none or a marker marks no test.
- `examples/envoy.yaml` is what the end-to-end test runs. Change Envoy behaviour there, then in the docs. What E1
  asks of it, `internal/envoycheck` checks: change both together.

## Standards

- Code passes `.golangci.toml`. A `nolint` names its linter and gives a reason.
- Exported identifiers have doc comments. Other comments say why, never what.
- `README.md` and `docs/` follow [docs/STYLE.md](docs/STYLE.md). Examples use `ExampleBot`, `bot.example.com`,
  `example.com`.
- A change in behaviour gets a line under `Unreleased` in `CHANGELOG.md`; release notes come from it.
- Images in `test/e2e/run.sh` are pinned by digest; a new Envoy or OpenBao version needs its digest added.
