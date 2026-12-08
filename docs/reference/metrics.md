# Metrics

With [`admin_listen`](config.md#admin_listen) or [`metrics_listen`](config.md#metrics_listen) set, crawl-signer
serves these at `/metrics` in the Prometheus text format, along with the Go runtime's and the process's standard
metrics (`go_*`, `process_*`).

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `crawl_signer_requests_total` | counter | `verdict` | Requests, by [verdict](refusals.md#reasons): `ok` or the refusal's reason |
| `crawl_signer_decision_seconds` | histogram | | Time from a request's headers to crawl-signer's answer, robots.txt fetch and signing included |
| `crawl_signer_robots_cache_hits_total` | counter | | robots.txt checks answered from a cached entry that hadn't expired |
| `crawl_signer_robots_cache_misses_total` | counter | | robots.txt checks that needed a fetch |
| `crawl_signer_robots_fetch_total` | counter | `outcome` | robots.txt fetches, by `2xx`, `3xx`, `4xx`, `5xx` or `error` (no answer, a refusal by the gateway, too many redirects). A `304` to a conditional fetch counts as `3xx` |
| `crawl_signer_robots_fetch_seconds` | histogram | | Duration of robots.txt fetches, redirects included |
| `crawl_signer_robots_fetches_in_flight` | gauge | | robots.txt fetches running. At the limit, a new fetch waits for one to finish, and its request is refused as `robots-unavailable` after 10 seconds |
| `crawl_signer_robots_fetches_limit` | gauge | | The most robots.txt fetches that run at once: `256` |
| `crawl_signer_robots_cache_entries` | gauge | | Origins in the robots.txt cache |
| `crawl_signer_robots_cache_bytes` | gauge | | Estimated size of the cached rules, against [`robots_cache_bytes`](config.md#robots_cache_bytes) |
| `crawl_signer_sign_total` | counter | `result` | Calls to the signing key, by `ok` or `error`, for requests and the key directory |
| `crawl_signer_sign_seconds` | histogram | | Duration of calls to the signing key |
| `crawl_signer_reloads_total` | counter | `result` | [Reloads](config.md#reload) of the keys and the `Signature-Agent` forms, by `ok` or `error`. After an `error` the keys and forms from before stay |
| `crawl_signer_state_writes_total` | counter | `result` | Writes of the [state files](config.md#state_file), by `ok` or `error`. After an `error` a file keeps the last snapshot written, unless only syncing its directory failed: then it holds the new one, which a power loss may undo |
| `crawl_signer_state_entries_dropped_total` | counter | | Holds, last requests and robots.txt copies left out of the state files to fit their [size bounds](config.md#state_file), counted at each write that leaves them out |
| `crawl_signer_pacing_store_seconds` | histogram | `operation` | With a [pacing store](config.md#pacing_store): duration of calls to Redis, by `check` (the look for lost keys, once a second), `held`, `hold` or `pace` |
| `crawl_signer_pacing_store_errors_total` | counter | `operation` | With a pacing store: calls to Redis that failed or timed out, by the same operations. Each failed `held` or `pace` refused a request as `pacing` |
| `crawl_signer_build_info` | gauge | `version` | Always `1`; the label names the running release |

`crawl_signer_sign_total`, `crawl_signer_reloads_total` and `crawl_signer_state_writes_total` have both labels from
the start, `crawl_signer_pacing_store_errors_total` every operation, and `crawl_signer_requests_total` every verdict,
so a `rate()` sees the first error or refusal. A call to the signing key happens once per authority and signature
window, not once per request: see [Signatures](../explanation/signatures.md#caching).

Envoy's own statistics complement these: `ext_proc` errors and timeouts appear under
`http.<stat_prefix>.ext_proc.*` on Envoy's admin interface. Envoy's timing of the `crawl_signer` cluster isn't a
decision time: a stream lasts until the origin answers.

## Health

crawl-signer serves the gRPC health service (`grpc.health.v1.Health`) on its socket. It answers `SERVING` from the
moment it accepts requests, which is after the signing key or Transit answered, and `NOT_SERVING` once it stops. For
a container without a shell, `crawl-signer -config <file> -healthcheck` asks it and exits `0` when it serves, as
`examples/compose.yaml` does. That command fails when the file no longer parses.
`crawl-signer -healthcheck -socket <path>` asks the socket at `<path>` without reading a file.
