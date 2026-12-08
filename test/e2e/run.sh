#!/usr/bin/env bash
# End-to-end test: Envoy with examples/envoy.yaml, crawl-signer, an origin
# that verifies signatures with another RFC 9421 library, Cloudflare's verifiers, and
# OpenBao and Vault for Transit. Runs with a private key file, a Transit key
# in OpenBao and one in Vault, then once with examples/firewall.nft loaded.
#
# Needs Docker with Compose, jq, openssl and Go.
# ENVOY_VERSION, OPENBAO_VERSION and VAULT_VERSION choose the versions;
# docs/testing.md lists the rest.
set -euo pipefail

cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

ENVOY_VERSION=${ENVOY_VERSION:-1.40.2}
OPENBAO_VERSION=${OPENBAO_VERSION:-2.7.3}
VAULT_VERSION=${VAULT_VERSION:-2.2.2}

# Images by digest: a tag can be moved, a digest can't. A new version needs
# its digest added here. (case, not an associative array: macOS has Bash 3.2.)
digest() {
  case $1 in
  envoy:1.40.2) echo sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb ;;
  envoy:1.39.6) echo sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed ;;
  openbao:2.7.3) echo sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 ;;
  vault:2.2.2) echo sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 ;;
  *)
    echo "no digest recorded for $1: add it to $0" >&2
    exit 1
    ;;
  esac
}
envoy_digest=$(digest "envoy:${ENVOY_VERSION}")
openbao_digest=$(digest "openbao:${OPENBAO_VERSION}")
vault_digest=$(digest "vault:${VAULT_VERSION}")

export ENVOY_IMAGE="envoyproxy/envoy:v${ENVOY_VERSION}@${envoy_digest}"
export OPENBAO_IMAGE="openbao/openbao:${OPENBAO_VERSION}@${openbao_digest}"
export VAULT_IMAGE="hashicorp/vault:${VAULT_VERSION}@${vault_digest}"
export RUST_IMAGE="rust:1.100.0-slim-trixie@sha256:3b199fd6db7d709274df56565b8f4003f9e30d7bfcff9d53148c86053b7855e2"
export ALPINE_IMAGE="alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"
export CURL_IMAGE="curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
export REDIS_IMAGE="redis:8.12.1-alpine@sha256:87c61606a75b9881ae72965b6c1e3a6d676294877cad108035812c34b06b7434"

WORK=$(mktemp -d)
export WORK
chmod 755 "${WORK}"

compose() { docker compose --progress quiet --file compose.yaml "$@"; }

cleanup() {
  status=$?
  if [[ ${status} -ne 0 ]]; then
    compose logs --no-color --tail 30 || true
    if [[ -n ${E2E_PAUSE:-} ]]; then
      echo "pausing ${E2E_PAUSE}s for inspection (WORK=${WORK})"
      sleep "${E2E_PAUSE}"
    fi
  fi
  compose down --volumes --timeout 1 >/dev/null 2>&1 || true
  rm -rf "${WORK}"
  exit "${status}"
}
trap cleanup EXIT

failed=0

# check NAME COMMAND...: runs COMMAND and records whether it succeeded.
check() {
  local name=$1
  shift
  if "$@"; then
    echo "  ok    ${name}"
  else
    echo "  FAIL  ${name}"
    failed=1
  fi
}

# fetch URL [CURL ARGS...]: sends a request through Envoy as a caller.
# Sets status, refusal (the x-crawl-gateway-refusal header) and body.
fetch() {
  local out
  out=$(compose exec -T "${client:-client}" curl -sS --max-time 20 --proxy http://127.0.0.1:3128 \
    -w '\n%{http_code}|%header{x-crawl-gateway-refusal}|%header{retry-after}' "$@" || true)
  body=$(sed '$d' <<<"${out}")
  IFS='|' read -r status refusal retry_after <<<"$(tail -n 1 <<<"${out}")"
  refusal=${refusal:-} retry_after=${retry_after:-}
}

is() { [[ $1 == "$2" ]]; }
# cloudflare_verifies X: Cloudflare's verifier accepts the signature of the
# request in body, for the public key X (base64url).
cloudflare_verifies() { compose exec -T cloudflare wba-verify "$1" <<<"${body}" >/dev/null; }
# public_x FILE: the base64 public key in FILE as base64url without padding,
# the form cloudflare_verifies takes.
public_x() { base64 -d <"$1" | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# cloudflare_validates_directory: Cloudflare's validator accepts the key
# directory the bot's site forwards to crawl-signer.
cloudflare_validates_directory() {
  compose exec -T cloudflare http-signature-directory https://bot.example.com >/dev/null
}
body_is() { jq -e "$1" <<<"${body}" >/dev/null 2>&1; }
# directory_lists N: the key directory lists N keys and carries N signatures.
directory_lists() {
  local headers
  headers=$(compose exec -T client curl -sS -D - -o /dev/null \
    http://signer:9200/.well-known/http-message-signatures-directory)
  compose exec -T client curl -sS http://signer:9200/.well-known/http-message-signatures-directory |
    jq -e ".keys | length == $1" >/dev/null &&
    [[ $(grep -i '^signature:' <<<"${headers}" | grep -o 'sig[0-9]*=:' | wc -l | tr -d ' ') == "$1" ]]
}
refused() { is "${status}" "$1" && is "${refusal}" "$2"; }
# logged FILTER: Envoy's access log has a line FILTER selects. Envoy writes
# the log every 10 seconds, so this waits up to 15.
logged() {
  for _ in $(seq 30); do
    compose logs --no-color --no-log-prefix "${logs_of:-envoy}" | grep '^{' | jq -e "$1" 2>/dev/null | grep -q . && return
    sleep 0.5
  done
  return 1
}

build() {
  case $(docker info --format '{{.Architecture}}') in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "unsupported Docker architecture" >&2 && exit 1 ;;
  esac
  (cd "${root}" && make build GOARCH="${arch}" >/dev/null)
  (cd "${root}" && CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -o "${WORK}/origin" ./test/e2e/origin)
  compose build cloudflare signer signer2 firewall >/dev/null
}

# Named-curve keys and SHA-256: LibreSSL, macOS's openssl, otherwise writes
# explicit curve parameters and signs with SHA-1, which Go, BoringSSL and
# rustls reject.
certificates() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes -sha256 -days 1 \
    -subj /CN=e2e-ca -keyout "${WORK}/ca.key" -out "${WORK}/ca.crt" 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes \
    -subj /CN=origin.test \
    -keyout "${WORK}/origin.key" -out "${WORK}/origin.csr" 2>/dev/null
  openssl x509 -req -in "${WORK}/origin.csr" -CA "${WORK}/ca.crt" -CAkey "${WORK}/ca.key" \
    -CAcreateserial -sha256 -days 1 -out "${WORK}/origin.crt" \
    -extfile <(printf 'subjectAltName=DNS:origin.test,DNS:norobots.test,DNS:broken.test,DNS:moved.test,DNS:slow.test,DNS:dictionary.test,DNS:changes.test,DNS:www.dictionary.test,DNS:bot.example.com') 2>/dev/null
  chmod 644 "${WORK}"/*.crt "${WORK}"/*.key
}

# signer_config SIGNING_KEY_JSON [PUBLISHED_KEYS_JSON [MORE_FIELDS]]: writes
# crawl-signer's configuration, to a file of its own name each time, which
# SIGNER_CONFIG names for compose.yaml. Docker's file sharing on macOS can
# show a container the cached size of a file an earlier run read under the
# same name, replaced or rewritten, and crawl-signer then reads half a file.
configs=0
signer_config() {
  local published="" more=""
  if [[ -n ${2:-} ]]; then
    published=",
  \"published_keys\": $2"
  fi
  if [[ -n ${3:-} ]]; then
    more=",
  $3"
  fi
  configs=$((configs + 1))
  export SIGNER_CONFIG="/e2e/signer-${configs}.json"
  cat >"${WORK}/signer-${configs}.json" <<EOF
{
  "listen": "/run/crawl-signer/grpc.sock",
  "envoy_socket": "/run/envoy/internal.sock",
  "admin_listen": "0.0.0.0:9100",
  "metrics_listen": "0.0.0.0:9101",
  "directory_listen": "0.0.0.0:9200",
  "user_agent": "Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example.com)",
  "from": "bot@example.com",
  "signature_agent": "https://bot.example.com",
  "signature_agent_form": "string",
  "signature_agent_form_by_host": {"dictionary.test": "dictionary"},
  "robots_agent": "ExampleBot",
  "robots_cache_bytes": 1048576,
  "state_file": "/var/lib/crawl-signer/state.json",
  "signing_key": $1${published}${more}
}
EOF
}

# setup_file [MORE_FIELDS]: a private key in a file, as a secret manager
# would deliver it; MORE_FIELDS go into the configuration as they are.
# Every configuration sets the Signature-Agent form Cloudflare verifies, the
# string, as its checks need it; dictionary.test gets the default form.
# The key comes from Go: macOS's LibreSSL can't make an Ed25519 key.
setup_file() {
  (cd "${root}" && go run ./test/e2e/origin -genkey "${WORK}")
  # The next key, published before it signs requests.
  mkdir -p "${WORK}/next"
  (cd "${root}" && go run ./test/e2e/origin -genkey "${WORK}/next")
  signer_config '{"private_key": {"filename": "/e2e/signing.pem"}}' \
    '[{"private_key": {"filename": "/e2e/next/signing.pem"}}]' "${1:-}"
  directory_keys=2
  transit_service=""
}

# transit SERVICE CLI: a Transit key in OpenBao or Vault; crawl-signer
# reads the token from its environment.
transit() {
  local service=$1 cli=$2 keyid
  transit_service=${service}
  compose up --detach --wait "${service}" >/dev/null
  for _ in $(seq 50); do
    compose exec -T "${service}" "${cli}" status >/dev/null 2>&1 && break
    sleep 0.2
  done
  compose exec -T "${service}" "${cli}" secrets enable transit >/dev/null
  compose exec -T "${service}" "${cli}" write -f transit/keys/web-bot-auth type=ed25519 >/dev/null
  compose exec -T "${service}" "${cli}" read -format=json transit/keys/web-bot-auth |
    jq -r '.data.keys["1"].public_key' >"${WORK}/public-key"
  keyid=$(cd "${root}" && go run ./test/e2e/origin -thumbprint "$(cat "${WORK}/public-key")")
  signer_config "{\"keyid\": \"${keyid}\", \"transit\": {\"address\": \"http://${service}:8200\",
    \"key\": \"web-bot-auth\", \"version\": 1, \"token\": {\"environment_variable\": \"BAO_TOKEN\"}}}"
}

# setup_transit: a Transit key in OpenBao.
setup_transit() {
  transit openbao bao
  directory_keys=1
}

# setup_vault: a Transit key in Vault.
setup_vault() {
  transit vault vault
  directory_keys=1
}

start() {
  compose up --detach origin signer envoy client cloudflare >/dev/null
  for _ in $(seq 100); do
    fetch http://origin.test/
    [[ ${status} != 000 ]] && started=$(date +%s) && return
    sleep 0.2
  done
  echo "Envoy did not answer" >&2
  exit 1
}

# wait_out_start [since]: waits until slow.test's Crawl-delay of 30 seconds has
# passed since crawl-signer started, or since the epoch second given. Until
# then crawl-signer refuses the first request to it, as it may have sent one
# before a restart.
wait_out_start() {
  local left=$((${1:-${started}} + 31 - $(date +%s)))
  ((left <= 0)) || sleep "${left}"
}

# run_checks: the checks, for one signing key.
run_checks() {
  # Guards: C1, I1
  fetch http://origin.test/page -H 'Accept: text/html'
  check "an allowed request reaches the origin over https" is "${status}" 200
  check "its signature verifies with the public key" body_is '.signature == "valid"'
  check "Signature-Agent has the string form" body_is '.agent_form == "string"'
  check "it went over TLS" body_is '.tls == true'
  check "it carries the configured User-Agent" \
    body_is '.headers["User-Agent"] == ["Mozilla/5.0 (compatible; ExampleBot/1.0; +https://bot.example.com)"]'
  check "it carries From" body_is '.headers["From"] == ["bot@example.com"]'
  check "it keeps a header crawl-signer doesn't set" body_is '.headers["Accept"] == ["text/html"]'

  # Guards: I1
  local x
  x=$(public_x "${WORK}/public-key")
  fetch http://origin.test/page
  check "Cloudflare's verifier accepts the signature" cloudflare_verifies "${x}"

  # Guards: I3
  fetch http://www.dictionary.test/page
  check "a host given the dictionary form gets a signature that verifies" body_is '.signature == "valid"'
  check "its Signature-Agent has the dictionary form" body_is '.agent_form == "dictionary"'

  # Guards: I4
  check "Cloudflare's validator accepts the key directory" cloudflare_validates_directory
  check "the directory lists ${directory_keys} key(s), each signing it" directory_lists "${directory_keys}"

  # Guards: I2
  fetch http://origin.test/page -H 'User-Agent: spoof' -H 'From: me@example.org' -H 'Signature: sig1=:AAAA:' \
    -H 'Signature-Agent: "https://spoof.example"' -H 'X-Example: kept'
  check "a caller's User-Agent is replaced" body_is '.headers["User-Agent"] | length == 1 and (.[0] | test("ExampleBot"))'
  check "a caller's From is replaced" body_is '.headers["From"] == ["bot@example.com"]'
  check "a caller's own Signature is replaced, and verifies" body_is '.signature == "valid"'
  check "a caller's other headers reach the origin" body_is '.headers["X-Example"] == ["kept"]'

  # The route's request_headers_to_remove, not crawl-signer, keeps these private.
  fetch http://origin.test/page -H 'Cookie: a=b' -H 'Authorization: Bearer x' -H 'X-Forwarded-For: 192.0.2.1' \
    -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' -H 'tracestate: a=b' \
    -H 'baggage: k=v' -H 'sentry-trace: 4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1' \
    -H 'X-Envoy-Upstream-Rq-Timeout-Ms: 1' -H 'X-Envoy-Retry-On: 5xx' -H 'X-Envoy-Original-Path: /admin'
  check "Envoy removes Cookie and Authorization" body_is '.headers | has("Cookie") or has("Authorization") | not'
  check "Envoy removes tracing headers" body_is \
    '.headers | keys | map(ascii_downcase) | map(select(. == "baggage" or . == "sentry-trace" or startswith("trace"))) == []'
  check "Envoy removes forwarding headers and its own" \
    body_is '.headers | keys | map(ascii_downcase) | map(select(startswith("x-"))) == []'
  # A 1 ms upstream timeout Envoy obeyed would answer 504.
  check "Envoy ignores a caller's x-envoy-* headers" is "${status}" 200
  check "a caller's x-envoy-* headers don't reach the origin" \
    body_is '.headers | keys | map(ascii_downcase) | map(select(startswith("x-envoy-"))) == []'

  # Guards: I1
  fetch http://origin.test/page -H 'X-Crawl-Scheme: http'
  check "X-Crawl-Scheme: http reaches the origin over plain http" body_is '.tls == false and .signature == "valid"'
  check "X-Crawl-Scheme doesn't reach the origin" body_is '.headers | has("X-Crawl-Scheme") | not'
  fetch http://origin.test/page -H 'X-Crawl-Scheme: https'
  check "X-Crawl-Scheme: https reaches the origin over https" body_is '.tls == true and .signature == "valid"'

  # Guards: C3
  fetch http://origin.test/page -H 'X-Crawl-Scheme: HTTP'
  check "a scheme the route wouldn't match is refused" refused 403 scheme

  # Guards: C1
  # plain.test has no certificate, so only a robots.txt fetched over plain
  # http can disallow /private.
  fetch http://plain.test/private -H 'X-Crawl-Scheme: http'
  check "robots.txt of a plain-http origin is fetched over plain http" refused 403 robots
  fetch http://plain.test/page -H 'X-Crawl-Scheme: http'
  check "a plain-http origin is crawled" body_is '.tls == false and .signature == "valid"'

  # Guards: C1
  fetch http://origin.test/private
  check "a path robots.txt disallows is refused" refused 403 robots
  fetch http://origin.test/%70rivate
  check "an encoded spelling of it is refused" refused 403 robots
  fetch --path-as-is http://origin.test/pub/../private
  check "a dot-segment spelling of it is refused" refused 403 robots
  fetch http://norobots.test/private
  check "a 404 robots.txt allows everything" is "${status}" 200
  fetch http://broken.test/page
  check "a 5xx robots.txt refuses everything" refused 503 robots-unavailable
  fetch http://moved.test/private
  check "a redirected robots.txt is followed" refused 403 robots
  # Not crawl-signer's own refetch, which needs an hour to pass and goes
  # through the internal listener: only that Envoy sends a caller's
  # If-None-Match on and brings the origin's 304 back.
  fetch http://origin.test/robots.txt -H 'If-None-Match: "robots-1"'
  check "a conditional request for robots.txt gets the origin's 304" is "${status}" 304

  # Guards: C2, C4
  # crawl-signer's own robots.txt fetch for slow.test goes first. Only if
  # Envoy's listener metadata marks it internal is it left unpaced.
  wait_out_start
  fetch http://slow.test/page
  check "the first request under a Crawl-delay goes through" is "${status}" 200
  fetch http://slow.test/page
  check "the next one within the delay is refused" refused 429 crawl-delay
  check "the refusal says when to retry" bash -c "[[ ${retry_after} =~ ^[0-9]+$ && ${retry_after} -ge 1 && ${retry_after} -le 30 ]]"

  # Guards: C2
  fetch 'http://busy.test/page?busy' -H 'X-Crawl-Scheme: http'
  check "an origin's 429 reaches the caller" bash -c "[[ ${status} == 429 && -z '${refusal}' ]]"
  fetch http://busy.test/page -H 'X-Crawl-Scheme: http'
  check "its Retry-After holds the next request" refused 429 retry-after
  check "the refusal says when to retry" bash -c "[[ ${retry_after} =~ ^[0-9]+$ && ${retry_after} -ge 1 && ${retry_after} -le 30 ]]"

  # Guards: C3
  fetch http://origin.test/page -X POST
  check "POST is refused" refused 405 method
  fetch http://origin.test/page -H 'Content-Length: 4' --data-binary abcd -X GET
  check "a request body is refused" refused 413 body
  fetch http://origin.test:8443/page
  check "a port other than the scheme's is refused" refused 403 port
  fetch http://127.0.0.1/page
  check "a loopback address is refused" refused 403 target
  fetch "http://[::ffff:10.0.0.1]/page"
  check "an IPv4-mapped private address is refused" refused 403 target

  # Guards: I5
  check "the access log records the verdict and the robots.txt outcome" logged \
    'select(.path == "/private" and .verdict == "robots" and .robots == "disallowed" and .robots_rule == "/private")'
  check "the access log records crawl-signer's own robots.txt fetches" logged \
    'select(.path == "/robots.txt" and .robots == "skipped")'
  check "the access log records the caller's address" logged \
    'select(.path == "/private" and (.caller_address | test("^[0-9a-f.:\\[\\]]+:[0-9]+$")))'
  check "metrics count verdicts" bash -c \
    'docker compose --file compose.yaml exec -T client curl -sS http://signer:9100/metrics |
      grep -q "^crawl_signer_requests_total{verdict=\"robots\"} [1-9]"'
  check "the health check passes" compose exec -T signer /crawl-signer -config "${SIGNER_CONFIG}" -healthcheck
  check "crawl-signer finds Envoy's configuration to meet E1" check_envoy
}

# refresh_robots ORIGIN: asks the running crawl-signer for ORIGIN's
# robots.txt again, as an operator does in a container without a shell.
refresh_robots() {
  compose exec -T signer /crawl-signer -socket /run/crawl-signer/grpc.sock -refresh-robots "$1" >/dev/null 2>&1
}

# refresh_refused ORIGIN: the running crawl-signer doesn't fetch ORIGIN's
# robots.txt again.
refresh_refused() { ! refresh_robots "$1"; }

# admin_refresh METHOD ORIGIN: the status the admin listener answers a
# refresh of ORIGIN's robots.txt with.
admin_refresh() {
  compose exec -T client curl -sS -o /dev/null -w '%{http_code}' -X "$1" \
    --get --data-urlencode "origin=$2" http://signer:9100/robots/refresh
}

# admin_refresh_fails WHY ORIGIN: the admin listener answers a refresh of
# ORIGIN's robots.txt with a 502 that gives WHY.
admin_refresh_fails() {
  local answer
  answer=$(compose exec -T client curl -sS -X POST -w '%{http_code}' \
    --get --data-urlencode "origin=$2" http://signer:9100/robots/refresh)
  [[ ${answer} == *"$1"*502 ]]
}

# status_becomes STATUS URL: a request for URL is answered with STATUS, at
# once or a moment later.
status_becomes() {
  for _ in $(seq 20); do
    fetch "$2"
    [[ ${status} == "$1" ]] && return
    sleep 0.5
  done
  return 1
}

# run_refresh_checks: a site changes its robots.txt, and an operator has
# crawl-signer fetch it again: with the command, on the admin listener, and
# with SIGUSR1 for every origin.
run_refresh_checks() {
  # Guards: C1
  fetch http://changes.test/page
  check "a path robots.txt allows goes through" is "${status}" 200
  fetch http://changes.test/flip
  fetch http://changes.test/page
  check "a changed robots.txt doesn't apply while its copy is cached" is "${status}" 200
  check "-refresh-robots fetches it again" refresh_robots https://changes.test
  fetch http://changes.test/page
  check "from then on the changed robots.txt applies" refused 403 robots
  check "a second refresh within a minute is refused" refresh_refused https://changes.test

  check "the admin listener fetches a robots.txt again on a POST" is "$(admin_refresh POST https://norobots.test)" 204
  check "it refuses a second one within a minute" is "$(admin_refresh POST https://norobots.test)" 429
  check "it refuses a GET" is "$(admin_refresh GET https://origin.test)" 405
  check "it refuses what is no origin" is "$(admin_refresh POST https://origin.test/page)" 400
  # Guards: C3
  # The origin comes from the operator's request, past the caller's rules:
  # the rules must stop the fetch itself.
  check "the rules refuse the fetch from a loopback address" \
    admin_refresh_fails "gateway refused: target" http://127.0.0.1
  check "the rules refuse the fetch from a private address" \
    admin_refresh_fails "gateway refused: target" http://10.0.0.1
  check "the metrics-only listener serves the metrics" \
    compose exec -T client curl -sSf -o /dev/null http://signer:9101/metrics
  check "it fetches no robots.txt again" is "$(compose exec -T client curl -sS -o /dev/null -w '%{http_code}' \
    -X POST 'http://signer:9101/robots/refresh?origin=*')" 404

  fetch http://changes.test/flip
  compose kill --signal USR1 signer >/dev/null
  check "after SIGUSR1, a robots.txt that changed back applies again" status_becomes 200 http://changes.test/page

  # Every copy is due now, so this request starts crawl-signer's own refetch
  # of origin.test's robots.txt, which names the copy it holds.
  fetch http://origin.test/page
  check "a refetch of an unchanged robots.txt is answered with 304" logged \
    'select(.authority == "origin.test" and .path == "/robots.txt" and .robots == "skipped" and .response_code == 304)'
}

# run_reload_checks: a rotation's swap on the running crawl-signer. The
# signing key and the published key trade places in the configuration, which
# keeps its length: see signer_config for why that matters.
run_reload_checks() {
  local config="${WORK}/${SIGNER_CONFIG#/e2e/}" swapped next_x
  swapped=$(sed -e 's|"/e2e/signing.pem"|"@"|' -e 's|"/e2e/next/signing.pem"|"/e2e/signing.pem"|' \
    -e 's|"@"|"/e2e/next/signing.pem"|' "${config}")
  cat >"${config}" <<<"${swapped}"
  compose kill --signal HUP signer >/dev/null
  next_x=$(public_x "${WORK}/next/public-key")

  # Guards: I3
  check "SIGHUP makes crawl-signer read its keys again" reloaded
  fetch http://origin.test/page
  check "the next request is signed with the key that was published" cloudflare_verifies "${next_x}"
  check "the directory still lists both keys, each signing it" directory_lists 2
  check "Cloudflare's validator still accepts it" cloudflare_validates_directory
}
# reloaded: crawl-signer logged that it reloaded its keys. The log is read
# whole first, as rejected reads its listing.
reloaded() {
  local logs
  for _ in $(seq 20); do
    logs=$(compose logs --no-color signer 2>/dev/null) && grep -q 'reloaded its keys' <<<"${logs}" && return
    sleep 0.5
  done
  return 1
}

# run_outage_checks: the Transit server stops answering, and answers again.
run_outage_checks() {
  # Guards: I1
  # This request leaves a signature for origin.test that is valid for at
  # least 10 more seconds. plain.test. with its trailing dot has none: its
  # robots.txt is cached under the name without the dot, its signature isn't.
  fetch http://origin.test/page
  compose pause "${transit_service}" >/dev/null
  fetch http://origin.test/page
  check "with the signing key unreachable, a cached signature is still sent" body_is '.signature == "valid"'
  fetch http://plain.test./page -H 'X-Crawl-Scheme: http'
  check "an authority without a signature is refused, not sent unsigned" refused 503 signing
  compose unpause "${transit_service}" >/dev/null
  sleep 6 # crawl-signer asks the key again for a failed authority after 5 seconds.
  fetch http://plain.test./page -H 'X-Crawl-Scheme: http'
  check "once the key answers again, the request is signed" body_is '.signature == "valid"'
  check "metrics count the failed calls to the key" bash -c \
    'docker compose --file compose.yaml exec -T client curl -sS http://signer:9100/metrics |
      grep -q "^crawl_signer_sign_total{result=\"error\"} [1-9]"'
}

# robots_fetches_zero: crawl-signer has fetched no robots.txt since it started.
# Its metrics are there, so an absent sample means no fetch, not no answer.
robots_fetches_zero() {
  local metrics
  metrics=$(compose exec -T client curl -fsS http://signer:9100/metrics) &&
    grep -q '^crawl_signer_build_info' <<<"${metrics}" &&
    ! grep -Eq '^crawl_signer_robots_fetch_total(\{.*\})? [1-9]' <<<"${metrics}"
}

# reaches_origin URL [CURL ARGS...]: a request for URL reaches the origin, at
# once or within 40 seconds: a Crawl-delay or a hold from earlier checks may
# refuse it first, and a refused request changes nothing.
reaches_origin() {
  for _ in $(seq 40); do
    fetch "$@"
    [[ -z ${refusal} && ${status} != 000 && ! ${status} =~ ^5 ]] && return
    sleep 1
  done
  return 1
}

# run_down_check: crawl-signer itself stops, and starts again: with a signal
# it handles, which writes its state file, and with SIGKILL, which leaves the
# last periodic snapshot.
run_down_check() {
  # slow.test's last request and busy.test's hold are what the state file
  # keeps, so both must reach the origin now. The checks before may have
  # left slow.test's Crawl-delay or busy.test's hold running. A request to
  # busy.test also fetches its robots.txt again, which SIGUSR1 made due:
  # refused, it would leave the copy due, to be fetched after the restart.
  wait_out_start
  check "before the stop, a request to slow.test goes through" reaches_origin http://slow.test/page
  check "before the stop, busy.test asks for a pause" \
    reaches_origin 'http://busy.test/page?busy' -H 'X-Crawl-Scheme: http'
  busy_at=$(date +%s)
  sleep 10

  # Guards: I1
  compose stop signer >/dev/null
  fetch http://origin.test/page
  check "nothing is sent while crawl-signer is down" bash -c "[[ ${status} =~ ^5 ]]"

  compose start signer >/dev/null
  check "crawl-signer answers again after a restart" status_becomes 200 http://origin.test/page

  # Guards: C2
  # Stopped with SIGTERM, crawl-signer wrote its holds, its last requests and
  # its robots.txt copies, and takes them up again.
  fetch http://busy.test/page -H 'X-Crawl-Scheme: http'
  check "after a stop, a Retry-After hold still holds" refused 429 retry-after
  fetch http://slow.test/page
  check "after a stop, a Crawl-delay continues from the last request" bash -c \
    "[[ ${status} == 429 && ${refusal} == crawl-delay && ${retry_after} =~ ^[0-9]+\$ && ${retry_after} -le 22 ]]"
  fetch http://origin.test/page
  fetch http://slow.test/robots.txt
  check "after a stop, no robots.txt is fetched again" robots_fetches_zero

  # Killed, crawl-signer leaves only its last periodic snapshot, which has
  # the holds but no last requests, so a Crawl-delay counts from its start.
  # A request during the first hold is refused and leaves it as it is, so wait
  # it out: the kill then finds a fresh hold of 30 seconds in the snapshot.
  wait_out_start "${busy_at}"
  fetch 'http://busy.test/page?busy' -H 'X-Crawl-Scheme: http'
  sleep 11 # A snapshot is written within 10 seconds of a hold changing.
  compose kill signer >/dev/null
  compose start signer >/dev/null
  check "crawl-signer answers again after a kill" status_becomes 200 http://origin.test/page

  # Guards: C2
  fetch http://busy.test/page -H 'X-Crawl-Scheme: http'
  check "after a crash, a Retry-After hold still holds" refused 429 retry-after
  fetch http://slow.test/page
  check "after a crash, a Crawl-delay counts from the start" bash -c \
    "[[ ${status} == 429 && ${refusal} == crawl-delay && ${retry_after} =~ ^[0-9]+\$ && ${retry_after} -ge 25 ]]"
}

# rejected: the firewall's reject rules counted a packet. The listing is read
# whole first: grep -q leaves at its first match, and with pipefail a
# listing still being written then fails the pipeline.
rejected() {
  local rules
  rules=$(compose exec -T firewall nft list table inet crawl_gateway) &&
    grep -q 'counter packets [1-9].* reject' <<<"${rules}"
}

# check_envoy: crawl-signer's own check of the running Envoy's configuration.
check_envoy() {
  compose exec -T signer /crawl-signer -config "${SIGNER_CONFIG}" -check-envoy /run/envoy/admin.sock >/dev/null
}

# run_firewall_checks: examples/firewall.nft, loaded into Envoy's network
# namespace. Every origin of this test has a private address, as a public
# name that resolves to an internal address has, so the rules must stop
# Envoy from connecting to one. The request after loading them goes to a
# name Envoy holds no connection to: one it has open would stall instead of
# failing.
run_firewall_checks() {
  fetch http://origin.test/page
  check "without the firewall, Envoy connects to a name with a private address" is "${status}" 200
  check "the firewall rules load" compose exec -T firewall nft -f /firewall.nft
  fetch http://norobots.test/page
  check "with it, not even the robots.txt fetch leaves" refused 503 robots-unavailable
  check "the firewall rejected Envoy's connection" rejected
  check "Envoy's access log shows the connection failed" logged \
    'select(.authority == "norobots.test" and .path == "/robots.txt" and .response_flags == "UF")'
}

# run_load: requests per second and latency through the gateway, and for
# comparison straight to the origin, which verifies each signature itself.
# One host, so its robots.txt and signature are cached after the first
# request: what is measured is Envoy, the ext_proc stream and crawl-signer's
# decision.
run_load() {
  (cd "${root}" && CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -o "${WORK}/load" ./test/e2e/load)
  compose up --detach load >/dev/null
  local c
  for c in 1 16 64 256; do
    echo "through the gateway: $(compose exec -T load /e2e/load -c "${c}" -d "${E2E_LOAD_SECONDS:-10}s" \
      -proxy http://127.0.0.1:3128 -url http://origin.test/page)"
    echo "straight to the origin: $(compose exec -T load /e2e/load -c "${c}" -d "${E2E_LOAD_SECONDS:-10}s" \
      -ca /e2e/ca.crt -url https://origin.test/page)"
  done
}

build
certificates

# E2E_LOAD=file, transit or vault measures instead of testing.
if [[ -n ${E2E_LOAD:-} ]]; then
  echo "Envoy ${ENVOY_VERSION}, load, signing key: ${E2E_LOAD}"
  "setup_${E2E_LOAD}"
  start
  run_load
  compose down --volumes --timeout 1 >/dev/null 2>&1
  exit 0
fi
for key in file transit vault; do
  echo "Envoy ${ENVOY_VERSION}, signing key: ${key}"
  "setup_${key}"
  start
  run_checks
  run_refresh_checks
  if [[ -n ${transit_service} ]]; then
    run_outage_checks
  else
    run_reload_checks
  fi
  run_down_check
  compose down --volumes --timeout 1 >/dev/null 2>&1
done

# gateways_used: how many gateways the front Envoy's access log names.
gateways_used() {
  compose logs --no-color --no-log-prefix front | grep '^{' | jq -r '.gateway' | sort -u | grep -c .
}

# all_refused_as_method: every one of 20 hosts gets an answer from a gateway.
# POST is refused at once, without a robots.txt fetch.
all_refused_as_method() {
  local i
  for i in $(seq 20); do
    fetch "http://host-${i}.test/" -X POST
    refused 405 method || return 1
  done
}

# gateways_healthy: how many gateways the front Envoy holds healthy.
gateways_healthy() {
  compose exec -T --user 0 front-client curl -sS --unix-socket /run/envoy/admin.sock http://admin/clusters |
    grep -c '^gateways::.*::health_flags::healthy$'
}

# run_front_checks: two gateways behind examples/front-envoy.yaml. The
# gateways run examples/envoy.yaml with their callers' listener on every
# address, since the front Envoy is another container.
run_front_checks() {
  client=front-client logs_of=front

  fetch http://origin.test/page
  check "a request through the front Envoy reaches the origin" is "${status}" 200
  check "it is signed" body_is '.signature == "valid"'
  check "the front Envoy's hash key doesn't reach the origin" body_is '.headers | has("X-Crawl-Shard") | not'

  # Guards: C2
  # Two gateways pace on their own: only if every spelling of an origin
  # reaches the same one does its Crawl-delay hold.
  wait_out_start
  fetch http://slow.test/page
  check "the first request under a Crawl-delay goes through" is "${status}" 200
  local url held=0
  for url in http://slow.test/page http://slow.test/other http://SLOW.test/page \
    http://slow.test:443/page http://slow.test./page http://slow.test/page; do
    fetch "${url}"
    refused 429 crawl-delay || held=1
  done
  check "every later one is refused, however the origin is written" is "${held}" 0

  check "20 hosts are each answered by a gateway" all_refused_as_method
  sleep 11 # Envoy writes its access log every 10 seconds.
  check "both gateways answer for some of them" is "$(gateways_used)" 2

  compose stop envoy2 signer2 >/dev/null
  sleep 8 # Two failed health checks, 2 seconds apart, each after a 1-second timeout.
  check "with one gateway gone, the other answers for all 20" all_refused_as_method

  unset client logs_of
}

echo "Envoy ${ENVOY_VERSION}, several gateways"
setup_file
sed 's/socket_address: { address: 127.0.0.1, port_value: 3128 }/socket_address: { address: 0.0.0.0, port_value: 3128 }/' \
  "${root}/examples/envoy.yaml" >"${WORK}/gateway.yaml"
export ENVOY_CONFIG="${WORK}/gateway.yaml"
compose up --detach origin signer envoy signer2 envoy2 front front-client >/dev/null
# Both gateways must answer, and the front Envoy must send to both: an
# origin whose gateway joins late moves to it, away from the gateway that
# paced it. A gateway whose name didn't resolve when the front Envoy started
# joins at the next DNS refresh, up to 5 seconds later, so the test asks the
# front Envoy instead of waiting a fixed time.
for gateway in gateway-1 gateway-2; do
  for _ in $(seq 100); do
    compose exec -T front-client curl -sS -o /dev/null --max-time 5 \
      --proxy "http://${gateway}.example.internal:3128" http://origin.test/ 2>/dev/null && break
    sleep 0.2
  done
done
started=$(date +%s)
for _ in $(seq 100); do
  [[ $(gateways_healthy) == 2 ]] && break
  sleep 0.2
done
if [[ $(gateways_healthy) != 2 ]]; then
  echo "the front Envoy does not hold both gateways healthy" >&2
  exit 1
fi
sleep 2 # Envoy's workers learn of a gateway up to a second after its health check passed.
run_front_checks
compose down --volumes --timeout 1 >/dev/null 2>&1
unset ENVOY_CONFIG

# pacing_store_calls: crawl-signer's metrics count calls to the pacing store.
pacing_store_calls() {
  compose exec -T client curl -sS http://signer:9100/metrics |
    grep -Eq '^crawl_signer_pacing_store_seconds_count\{operation="pace"\} [1-9]'
}

# run_shared_checks: two gateways, each with its own crawl-signer, that share
# a pacing store in Redis. Requests to one origin go through both, with
# nothing in front to send an origin to one of them.
run_shared_checks() {
  local gateway2=(--proxy http://gateway-2.example.internal:3128)

  # Guards: C2
  # Redis started empty, which starts the start-time rule.
  wait_out_start
  fetch http://slow.test/page
  check "the first request under a Crawl-delay goes through one gateway" is "${status}" 200
  fetch http://slow.test/page "${gateway2[@]}"
  check "the next, through the other gateway, waits for the Crawl-delay" refused 429 crawl-delay

  fetch 'http://busy.test/page?busy' -H 'X-Crawl-Scheme: http'
  fetch http://busy.test/page -H 'X-Crawl-Scheme: http' "${gateway2[@]}"
  check "a Retry-After one gateway saw holds the origin at the other" refused 429 retry-after
  check "metrics count the calls to the pacing store" pacing_store_calls

  # Guards: C2
  compose stop redis >/dev/null
  fetch http://origin.test/page
  check "with the pacing store down, a request is refused" refused 503 pacing
  check "and the refusal asks to retry in a second" is "${retry_after}" 1
  compose start redis >/dev/null
  check "once it answers again, requests go through" status_becomes 200 http://origin.test/page
  sleep 2 # Each crawl-signer looks for lost keys once a second.
  fetch http://slow.test/other "${gateway2[@]}"
  check "a pacing store that lost its keys starts the start-time rule" refused 429 crawl-delay
}

echo "Envoy ${ENVOY_VERSION}, a pacing store shared by two gateways"
setup_file '"pacing_store": {"redis": {"address": "redis:6379", "username": "crawl-signer",
  "password": {"inline_string": "secret"}}}'
export ENVOY_CONFIG="${WORK}/gateway.yaml"
compose up --detach redis origin signer envoy signer2 envoy2 client >/dev/null
for gateway in gateway-1 gateway-2; do
  for _ in $(seq 100); do
    compose exec -T client curl -sS -o /dev/null --max-time 5 \
      --proxy "http://${gateway}.example.internal:3128" http://origin.test/ 2>/dev/null && break
    sleep 0.2
  done
done
started=$(date +%s)
run_shared_checks
compose down --volumes --timeout 1 >/dev/null 2>&1
unset ENVOY_CONFIG

# fetch_suffixed HOST PATH: sends a request for HOST, a name with the suffix,
# straight to Envoy's listener, as a caller whose DNS resolves the suffix to
# the gateway does, not as to a proxy.
fetch_suffixed() {
  local out
  out=$(compose exec -T client curl -sS --max-time 20 --connect-to "::127.0.0.1:3128" \
    -w '\n%{http_code}|%header{x-crawl-gateway-refusal}|%header{retry-after}' "http://$1$2" || true)
  body=$(sed '$d' <<<"${out}")
  IFS='|' read -r status refusal retry_after <<<"$(tail -n 1 <<<"${out}")"
  refusal=${refusal:-} retry_after=${retry_after:-}
}

# run_suffix_checks: examples/suffix.lua before ext_proc. crawl-signer must
# see, check and sign for the name without the suffix.
run_suffix_checks() {
  # Guards: I3
  # The origin verifies the signature against the Host it received.
  fetch_suffixed origin.test.egress.internal /page
  check "a request for a suffixed hostname reaches the origin over https" body_is '.tls == true'
  check "the origin receives the name without the suffix" body_is '.host == "origin.test"'
  check "the signature covers that name" body_is '.signature == "valid"'
  fetch_suffixed ORIGIN.test.EGRESS.internal. /page
  check "the suffix is found in any case and with a trailing dot" body_is '.signature == "valid"'

  # Guards: C1, C3
  fetch_suffixed origin.test.egress.internal /private
  check "robots.txt of the real name applies" refused 403 robots
  fetch_suffixed 127.0.0.1.egress.internal /page
  check "an internal address under the suffix is refused" refused 403 target

  fetch http://origin.test/page
  check "a request without the suffix still goes through" body_is '.signature == "valid"'
  check "the access log names the origin, not the suffixed name" logged \
    'select(.authority == "origin.test" and .path == "/private" and .verdict == "robots")'
}

echo "Envoy ${ENVOY_VERSION}, hostname suffix"
setup_file
awk '/^          - name: envoy.filters.http.ext_proc$/ {
  print "          - name: envoy.filters.http.lua"
  print "            typed_config:"
  print "              \"@type\": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua"
  print "              default_source_code:"
  print "                filename: /etc/envoy/suffix.lua"
} { print }' "${root}/examples/envoy.yaml" >"${WORK}/suffix.yaml"
export ENVOY_CONFIG="${WORK}/suffix.yaml"
start
run_suffix_checks
check "crawl-signer finds this configuration to meet E1 too" check_envoy
compose down --volumes --timeout 1 >/dev/null 2>&1
unset ENVOY_CONFIG

# run_component_checks: every signature component and a nonce, through the
# real Envoy, verified by the test origin's other RFC 9421 implementation.
run_component_checks() {
  local all='["\"@authority\"","\"@method\"","\"@path\"","\"@query\"","\"@target-uri\"","\"signature-agent\""]'

  # Guards: I3
  fetch 'http://origin.test/page?x=1'
  check "a signature with every component and a nonce verifies" body_is '.signature == "valid"'
  check "it covers every component" body_is ".components == ${all}"
  check "it has a nonce" body_is '.nonce == true'
  check "Cloudflare's crate verifies it over the values the wrapper derives" \
    cloudflare_verifies "$(public_x "${WORK}/public-key")"
  fetch --head http://origin.test/page
  check "a HEAD request's signature verifies" is "${status}" 200
  fetch --path-as-is 'http://origin.test/x/../page?q=%41'
  check "a path Envoy forwards as received is signed as received" body_is '.signature == "valid"'
  fetch http://ORIGIN.test/page
  check "an upper-case host is signed as the origin receives it" body_is '.signature == "valid"'
  fetch http://origin.test:443/page
  check "a host with the scheme's port is signed as the origin receives it" body_is '.signature == "valid"'
}

echo "Envoy ${ENVOY_VERSION}, signature components"
setup_file '"signature_components": ["@target-uri", "@query", "@path", "@method"], "signature_nonce": true'
start
run_component_checks
compose down --volumes --timeout 1 >/dev/null 2>&1

echo "Envoy ${ENVOY_VERSION}, firewall"
setup_file
start
compose up --detach firewall >/dev/null
run_firewall_checks
compose down --volumes --timeout 1 >/dev/null 2>&1

if [[ ${failed} -ne 0 ]]; then
  echo "end-to-end test failed" >&2
  exit 1
fi
echo "end-to-end test passed"
