# Releasing

A release is a `vX.Y.Z` tag on `main` (see `release.yml`). Only repository admins can create one, and the workflow stops
before building when the tagged commit isn't on `main`. Before tagging, check that crawl-signer's guarantees hold for the
commit, as [Guarantees](reference/guarantees.md) describes them:

1. CI is green on the commit: lint, the Go tests (including the check that every published guarantee is
   guarded), the vulnerability scan, and the end-to-end test on every Envoy version in its matrix. The release
   workflow runs the same checks on the tag and stops if one fails.
2. The weekly fuzz run on `main` succeeded within the last 7 days. Check by hand whether a failing input is
   still open.
3. `CHANGELOG.md` has a section for the version, with its date, and `[Unreleased]` is empty. The links at its
   end compare `[Unreleased]` from the new tag, and the version from the tag before it.
4. A build of the commit with the toolchain `go.mod` names gives a checksum. The release workflow builds the
   tag again on an arm64 runner and refuses to publish if the two differ:

   ```bash
   GOTOOLCHAIN=go$(awk '/^go / { print $2 }' go.mod) make build GOARCH=amd64 VERSION=v0.2.0
   sha256sum bin/*_linux_amd64
   ```

Then tag the commit, signed, and push the tag:

```bash
git tag -s v0.2.0 -m v0.2.0
git push origin v0.2.0
```

The workflow builds both architectures and packs each binary into a Debian package, as `nfpm.yaml` describes. That
job holds no signing identity. The `attest` reusable workflow of `matchory/deb-repository` attests the packages:
`deb.matchory.net` accepts their provenance from it only. The workflow then attests the binaries itself and creates
the GitHub release with the binaries, the packages, `SHA256SUMS` and the version's section of `CHANGELOG.md` as its
notes. It publishes the packages to the apt repository at `deb.matchory.net`. A failed publish leaves the release
without its packages in the repository: run the job again. It also builds the container image from the released
binaries, pushes it to `ghcr.io/matchory/crawl-signer` as the version and `latest`, and attests it. A new package on
GHCR is private: after the first release, make it public in the package's settings.

After it finishes, check the release as a user would: [Verify a release](guides/verify-a-release.md).

The release notes list the published guarantees and the tests that guard each: paste the output of

```bash
go test -v -run TestEveryGuaranteeIsGuarded . | grep -E ': [CI][0-9]'
```
