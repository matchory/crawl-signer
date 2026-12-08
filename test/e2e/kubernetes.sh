#!/usr/bin/env bash
# Applies examples/kubernetes.yaml to a cluster, with crawl-signer built from
# this checkout, and runs the checks of docs/guides/deploy-on-kubernetes.md
# that need no origin on the internet.
#
# Creates a kind cluster and deletes it afterwards. KUBE_CONTEXT names an
# existing cluster to use instead, whose nodes must see this Docker's images.
#
# Needs Docker, kubectl, Go and, without KUBE_CONTEXT, kind. The cluster needs
# a default StorageClass for the state volume (kind has one).
set -euo pipefail

cd "$(dirname "$0")"
root=$(cd ../.. && pwd)

cluster=crawl-signer-e2e
image=crawl-signer:e2e
CURL_IMAGE="curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
ALPINE_IMAGE="alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f"

WORK=$(mktemp -d)
context=${KUBE_CONTEXT:-kind-${cluster}}
k() { kubectl --context "${context}" --namespace crawl-gateway "$@"; }

cleanup() {
  status=$?
  if [[ ${status} -ne 0 ]]; then
    k get pods --output wide || true
    k logs deployment/crawl-gateway --all-containers --tail 30 || true
  fi
  if [[ -z ${KUBE_CONTEXT:-} ]]; then
    kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true
  else
    kubectl --context "${context}" delete namespace crawl-gateway --wait=false >/dev/null 2>&1 || true
  fi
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

# through_gateway POD [CURL ARGS...]: sends a request from POD through the
# gateway and prints its status and refusal.
through_gateway() {
  local pod=$1
  shift
  k exec "${pod}" -- curl -sS --max-time 20 --output /dev/null --proxy http://crawl-gateway:3128 \
    --write-out '%{http_code} %header{x-crawl-gateway-refusal}' "$@" 2>/dev/null || true
}
answers() { [[ $(through_gateway "${@:2}") == "$1" ]]; }
# eventually COMMAND...: runs COMMAND until it succeeds, for up to 30 seconds.
eventually() {
  for _ in $(seq 30); do
    "$@" && return
    sleep 1
  done
  return 1
}
# rotated: crawl-signer reloaded its keys, in the pod that was started first.
# The kubelet takes a minute or two to bring a changed Secret to the pod.
# The log is read whole first: grep -q leaves at its first match, and with
# pipefail a log still being written then fails the pipeline.
rotated() {
  local logs
  for _ in $(seq 90); do
    if logs=$(k logs deployment/crawl-gateway --container crawl-signer 2>/dev/null) &&
      grep -q 'reloaded its keys' <<<"${logs}"; then
      [[ $(k get pods --selector app=crawl-gateway \
        --output jsonpath='{.items[*].status.containerStatuses[*].restartCount}') == "0 0" ]]
      return
    fi
    sleep 2
  done
  return 1
}
# restored: the pod started after a rollout read the snapshot of a clean
# shutdown. The log is read whole, as in rotated.
restored() {
  local logs
  logs=$(k logs deployment/crawl-gateway --container crawl-signer 2>/dev/null) &&
    grep 'state restored' <<<"${logs}" | grep -q 'clean=true'
}
ready() { k rollout status deployment/crawl-gateway --timeout=180s >/dev/null; }
check_envoy() {
  k exec deployment/crawl-gateway --container crawl-signer -- \
    /crawl-signer -config /etc/crawl-signer/config.json -check-envoy /run/envoy/admin.sock >/dev/null
}

case $(docker info --format '{{.Architecture}}') in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) echo "unsupported Docker architecture" >&2 && exit 1 ;;
esac
(cd "${root}" && make build GOARCH="${arch}" >/dev/null)
docker build --quiet --tag "${image}" "${root}" >/dev/null

if [[ -z ${KUBE_CONTEXT:-} ]]; then
  kind create cluster --name "${cluster}" --wait 120s >/dev/null 2>&1
  kind load docker-image --name "${cluster}" "${image}" >/dev/null
fi

echo "Kubernetes, examples/kubernetes.yaml"
(cd "${root}" && go run ./test/e2e/origin -genkey "${WORK}")
kubectl --context "${context}" create namespace crawl-gateway >/dev/null
k create secret generic crawl-signer-key --from-file=key.pem="${WORK}/signing.pem" >/dev/null
# The guide's own command for Envoy's configuration.
sed 's/address: 127.0.0.1, port_value: 3128/address: 0.0.0.0, port_value: 3128/' "${root}/examples/envoy.yaml" |
  k create configmap envoy --from-file=envoy.yaml=/dev/stdin >/dev/null
# The example, with this checkout's crawl-signer in place of the release, and
# with what the guide adds for a release newer than the one the example
# names: the reload by itself, and probes that ask the socket.
sed -e "s|image: ghcr.io/matchory/crawl-signer:.*|image: ${image}|" \
  -e 's|"robots_cache_bytes": 67108864,|& "reload_interval_seconds": 30,|' \
  -e 's|"-config", "/etc/crawl-signer/config.json", "-healthcheck"|"-healthcheck", "-socket", "/run/crawl-signer/grpc.sock"|' \
  "${root}/examples/kubernetes.yaml" >"${WORK}/kubernetes.yaml"
# The example changing must not leave the test without either.
grep -q '"reload_interval_seconds": 30' "${WORK}/kubernetes.yaml"
[[ $(grep -c '"-socket", "/run/crawl-signer/grpc.sock"' "${WORK}/kubernetes.yaml") == 2 ]]
k apply --filename "${WORK}/kubernetes.yaml" >/dev/null
check "the gateway's pod becomes ready" ready

k run caller --image="${CURL_IMAGE}" --labels='crawl-gateway/caller=true' --command -- sleep infinity >/dev/null
k run stranger --image="${CURL_IMAGE}" --command -- sleep infinity >/dev/null
# A web server inside the cluster: an internal address behind a hostname.
k run web --image="${ALPINE_IMAGE}" --port=80 --expose --command -- sh -c \
  'while true; do printf "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n" | nc -l -p 80; done' \
  >/dev/null
k wait --for=condition=Ready pod/caller pod/stranger pod/web --timeout=180s >/dev/null

# A network plugin takes a moment to let a new pod's address in.
check "a labelled caller reaches crawl-signer through the Service" \
  eventually answers "405 method" caller --max-time 3 --request POST http://example.com/
check "crawl-signer finds Envoy's configuration to have what it relies on" check_envoy

# The two network policies. A cluster that doesn't enforce them fails here.
check "a pod without the label can't reach the gateway" answers "000 " stranger --max-time 5 http://example.com/
check "the caller reaches the web server directly" \
  bash -c "[[ \$(kubectl --context '${context}' --namespace crawl-gateway exec caller -- curl -sS --max-time 5 http://web/) == hello ]]"
check "the gateway can't reach it: an address inside the cluster" \
  answers "503 robots-unavailable" caller --header 'X-Crawl-Scheme: http' http://web.crawl-gateway.svc.cluster.local/

# A rotation: the Secret gets another key, and nothing is restarted.
mkdir "${WORK}/next"
(cd "${root}" && go run ./test/e2e/origin -genkey "${WORK}/next")
k create secret generic crawl-signer-key --from-file=key.pem="${WORK}/next/signing.pem" \
  --dry-run=client --output yaml | k apply --filename - >/dev/null 2>&1
check "a changed Secret reaches crawl-signer, which reloads without a restart" rotated

# A restart: the old pod writes its snapshot as it stops, and the new one,
# mounting the same claim, restores it.
k rollout restart deployment/crawl-gateway >/dev/null
check "the restarted gateway's pod becomes ready" ready
check "the restarted crawl-signer restored the snapshot of a clean shutdown" eventually restored

if [[ ${failed} -ne 0 ]]; then
  echo "Kubernetes test failed" >&2
  exit 1
fi
echo "Kubernetes test passed"
