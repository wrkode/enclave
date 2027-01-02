# Releasing enclave

A release is cut from `main` by pushing a tag `v<version>`. Two workflows run on the tag:

- `release` builds the static binaries for linux/amd64 and linux/arm64 and the binaries for
  macOS on Intel (darwin/amd64) and Apple silicon (darwin/arm64), each on a runner of that
  kind, and publishes a GitHub release with the four binaries, an SPDX SBOM of the crates
  they are built from, and a `SHA256SUMS` file covering them all. It records signed SLSA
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
   for binary in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
     curl -LO $base/enclave-$version-$binary
   done
   curl -LO $base/enclave-$version.spdx.json
   curl -LO $base/SHA256SUMS
   shasum -a 256 --check SHA256SUMS
   for binary in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
     gh attestation verify enclave-$version-$binary --repo wrkode/enclave
   done
   gh attestation verify oci://ghcr.io/wrkode/enclave:$version --repo wrkode/enclave
   docker run --rm ghcr.io/wrkode/enclave:$version --version
   ```

5. Edit the release notes on GitHub if the generated ones need context, for example a change
   that needs action from users.

6. Add a store written by the new release to the tests, and open a pull request with it:

   ```sh
   hack/store-fixture.sh ./enclave-$version-darwin-arm64
   ```

   Use the binary for the machine you are on. The script needs crane, cosign, helm and
   python3. It writes `tests/fixtures/stores/$version`, which `tests/older_stores.rs` picks up
   without any other change.

## Repairing a release

If publishing fails after the tag exists, run the `release` workflow by hand with the tag as
input. It builds from the tag again and replaces the assets of the existing release. The
`image` workflow can be run by hand on the tag in the same way.
