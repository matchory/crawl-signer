# nft, to load examples/firewall.nft into Envoy's network namespace. Envoy
# runs as root in the end-to-end test, so "envoy", the user the table names,
# is root here.
ARG ALPINE_IMAGE
FROM ${ALPINE_IMAGE}
# hadolint ignore=DL3018
RUN apk add --no-cache nftables && \
    echo 'envoy:x:0:0::/:/sbin/nologin' >>/etc/passwd
ENTRYPOINT []
