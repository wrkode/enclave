# Releasing enclave

A release is cut from `main` by pushing a tag `v<version>`. Two workflows run on the tag:

- `release` builds the static binaries for linux/amd64 and linux/arm64, each on a runner of
  that architecture, and publishes a GitHub release with the binaries, an SPDX SBOM of the
  crates they are built from, and a `SHA256SUMS` file covering both. It records signed SLSA
  build provenance and the SBOM as attestations of each binary.
- `image` builds the container image for both architectures, publishes it as
  `ghcr.io/wrkode/enclave:<version>`, and records signed build provenance for it in the
  registry.

The `image` run on a tag waits for any `image` run still building the same commit from
`main`, so it can start a few minutes after the tag is pushed.

## Steps

1. Open a pull request that:
   - sets `version` in `Cargo.toml` and updates `Cargo.lock` (`cargo check` does it)
   - moves the changelog's Unreleased section under the new version and date, and adds the
     comparison link at the bottom
   - updates the version in the README's install section and examples

2. Merge it once CI passes.

3. Tag the merge commit and push the tag:

   ```sh
   git fetch origin
   git tag -a v0.11.0 -m "enclave 0.11.0" origin/main
   git push origin v0.11.0
   ```

   The `release` workflow refuses a tag that does not match the version in `Cargo.toml`.

4. When both workflows have finished, check what was published:

   ```sh
   version=0.11.0
   base=https://github.com/wrkode/enclave/releases/download/v$version
   for arch in amd64 arm64; do curl -LO $base/enclave-$version-linux-$arch; done
   curl -LO $base/enclave-$version.spdx.json
   curl -LO $base/SHA256SUMS
   sha256sum --check SHA256SUMS
   gh attestation verify enclave-$version-linux-amd64 --repo wrkode/enclave
   gh attestation verify oci://ghcr.io/wrkode/enclave:$version --repo wrkode/enclave
   docker run --rm ghcr.io/wrkode/enclave:$version --version
   ```

5. Edit the release notes on GitHub if the generated ones need context, for example a change
   that needs action from users.

## Repairing a release

If publishing fails after the tag exists, run the `release` workflow by hand with the tag as
input. It builds from the tag again and replaces the assets of the existing release. The
`image` workflow can be run by hand on the tag in the same way.
