# crawl-signer's container image: the release binary on distroless static,
# which has CA certificates (for Transit over https) and a non-root user.
# The binary is built outside the image (make build, or the release's), so
# the image holds the same reproducible bytes as the release.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETARCH
COPY --chmod=0755 bin/crawl-signer_linux_${TARGETARCH} /crawl-signer

ENTRYPOINT ["/crawl-signer"]
CMD ["-config", "/etc/crawl-signer/config.json"]
