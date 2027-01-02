# Changelog

Notable changes to enclave. Versions follow [semantic versioning](https://semver.org/); before
1.0, a minor version may change the command line or the manifest format, and this file says
when it does.

## [Unreleased]

## [0.12.0] - 2027-01-02

### Added

- Release binaries for macOS 11 or newer, on Apple silicon and on Intel:
  `enclave-<version>-darwin-arm64` and `enclave-<version>-darwin-amd64`, with checksums and
  signed build provenance like the Linux ones. They are not signed or notarized by Apple.
  CI lints, tests and builds enclave on both kinds of Mac. Linux stays the primary target.
  The 0.11.0 release also got macOS binaries after it was published.
- [docs/compatibility.md](docs/compatibility.md): what enclave will keep working from one
  release to the next once it reaches 1.0, what is left out, and what already holds today.

### Changed

- An entry whose kind this release does not know, as a newer release may write, is no longer
  read as an image. It is listed with its recorded kind and checked by `verify`, but not served,
  extracted or copied, and `add`, `sync`, `remove` and `load` refuse to change a store that
  holds one. `load` refuses an archive that holds one before writing any of its blobs. Entries
  without a kind, written by other tools, are still read as images.

## [0.11.0] - 2026-12-30

### Added

- Keyless signatures logged by Rekor v2, which signs no times: the inclusion proof and the
  checkpoint signed by the log vouch for the entry, and RFC 3161 timestamps from a timestamp
  authority of the trusted root for the time. Timestamps are also checked on signatures
  logged by Rekor v1, which cosign 3 adds; every one must verify.
- Verification of charts. A policy can list rules under `charts`, matched against the chart's
  name, and then `add chart`, `sync`, `load` and `verify --policy` check charts the way they
  check images: one that fails is not recorded, or, already stored, is reported. A chart from a
  classic repository has no signatures, so a rule that matches it refuses it before it is
  downloaded. A policy without `charts` leaves charts unchecked, as before.
- Charts from a registry come with the cosign signature under their `.sig` tag, which is what
  cosign 2 writes, as images do. It is filed, served, copied and removed with the chart, and
  `sync` looks again for it.

### Changed

- `load --policy` now says how many items, rather than images, fail the policy.

## [0.10.0] - 2026-12-29

### Added

- Referrers that are an image index, such as one artifact per platform attached under a
  single subject, are stored with the manifests they list, and served, archived and copied
  like other referrers. They used to be skipped with a warning.
- Charts from a registry come with their referrers, such as signatures made by cosign 3.
  `add chart` and `sync` store them, and `sync` looks again for a chart it already has. They
  are served and copied under the chart's name, so `cosign verify` works against the mirror,
  and are removed with the chart. `--no-signatures` on `add chart`, or the new `signatures:
  false` on a chart in a content manifest, skips them and the signatures of the images the
  chart deploys.

### Changed

- A `sync` without network now gives one warning for each stored chart from a registry, as
  well as for each image, since both are asked about new referrers.

## [0.9.0] - 2026-12-29

### Added

- `serve registry` and `serve files` take `--client-ca`: with it, only clients presenting a
  certificate issued by one of the given authorities complete the TLS handshake.
  `--client-crl` refuses revoked client certificates. Both are read again every minute.

## [0.8.0] - 2026-12-28

### Added

- Verification policies, given with `--policy` or `ENCLAVE_POLICY`: `add image`, the images
  `add chart` finds, `sync` and `load` refuse images whose signatures do not satisfy the
  policy, and `verify --policy` checks the stored images. Rules accept signatures made with
  a public key or keyless through Sigstore (certificate identity and issuer), in the older
  cosign format or as Sigstore bundles, and optionally attestations of named types.
  Sigstore's public trusted root is built in.

### Changed

- An added image is written to the index together with its signatures and referrers, after
  they have been fetched, instead of before them.

## [0.7.0] - 2026-12-28

### Added

- `extract` unpacks an image into an empty directory: one platform's layers applied in order,
  with whiteouts, links and modes as a container runtime applies them. `--platform` chooses
  among the platforms stored. Owners are applied when running as root, and nothing is written
  outside the directory.

## [0.6.0] - 2026-12-28

### Added

- Credentials from Docker credential helpers: the helper named for a registry under
  `credHelpers`, or else the one named by `credsStore`, is asked before the `auths` entry.
  A configured helper that is not installed is reported, and its registries fall back to
  `auths` or no credentials.
- Identity tokens, from `identitytoken` in `auths` or from a helper, are exchanged at the
  registry's token endpoint for an access token.
- `sync` adds several images, charts and files at once, as many as `--jobs` allows, and still
  reports them in the manifest's order.
- `sync` looks for signatures and other referrers of images it already has, so an image signed
  after it was added gets the signature on the next `sync`. Only what is new is fetched and
  reported, and a registry that cannot be reached is a warning, not a failure.

### Changed

- A `sync` of images that are all stored still asks their registries about new signatures and
  referrers; `signatures: false` on an image turns that off.
- Progress lines about an image start with its name, so that lines of images added at the
  same time can be told apart.

## [0.5.0] - 2026-12-28

### Added

- An interrupted download of an image blob, or of a chart whose repository index gives its
  digest, continues from where it stopped instead of starting again. A failed connection is
  retried up to three more times in the same run, and the bytes already downloaded are kept
  under `tmp/partial/` for the next run.
- Blobs are downloaded several at once: up to four by default, set with `--jobs` or
  `ENCLAVE_JOBS`. A layer that several platforms share is downloaded once.

## [0.4.0] - 2026-12-28

### Added

- A roadmap, `ROADMAP.md`, of what is planned next and what is not planned.

### Changed

- Commands that change the store (`add`, `sync`, `remove` and `load`) take a lock on it, held
  in the file `enclave.lock` in the store's root. A second such command on the same store
  waits for the first to finish instead of losing its update. `verify`, `save`, `extract` and
  `copy` take the lock shared: they run together, but wait for such a command, and it waits
  for them, so a removal cannot delete what they are reading. The servers and `list` do not
  wait.

## [0.3.1] - 2026-12-28

### Changed

- A manifest, `Chart.yaml` or index that holds more than one YAML document is rejected with a
  plain message saying where the second document is, instead of one naming parser functions.
- Updated dependencies, among them zstd 0.14, base64 0.23 and sha2 0.11.

## [0.3.0] - 2026-12-28

### Added

- Releases carry an SPDX SBOM, and signed SLSA build provenance for the binaries and the
  container image, checked with `gh attestation verify`. `docs/releasing.md` describes how a
  release is made and checked.
- A security policy, a contributing guide, and issue and pull request templates.
- CI builds and tests with the minimum supported Rust version and checks the
  documentation.
- CI checks dependencies with cargo-deny for advisories, licences, duplicate crates and
  sources, on every change and weekly.

### Changed

- YAML (`Chart.yaml`, chart repository indexes, content manifests) is read and written with
  serde-saphyr, a parser written in safe Rust, instead of serde_yaml_ng and its unmaintained
  C translation, unsafe-libyaml. Documents parse the same way as before, with two
  exceptions: collections may nest 64 levels deep rather than 128, and a value with an
  unknown tag such as `!custom` is read as if untagged everywhere, where it used to be an
  error in `Chart.yaml`. The served Helm index quotes strings with double quotes instead of
  single quotes.
- The minimum supported Rust version is 1.89.
- The help for `serve` says it serves over HTTP or HTTPS.

## [0.2.0] - 2026-12-13

The first published release.

### Added

- A content store in the OCI image layout, holding images, Helm charts and files.
- `add image`, with every platform kept unless `--platform` names some; `x86_64` and `aarch64`
  are read as `amd64` and `arm64`.
- `add chart`, from a classic repository or a registry, with `--add-images` to add the images
  a chart deploys, found from the `helm.sh/images` annotation and `helm template`.
- `add file`, from a local path or a URL.
- `sync -f` with a `ContentManifest`, idempotent, and `--prune` to remove what the manifest no
  longer lists, unless something failed to sync.
- `list`, `remove`, `verify`, `extract`, and `copy` to push the store to another registry.
- `save` and `load`, to move the store as one tar and zstd archive.
- `serve registry`, a read-only OCI registry that answers the referrers API and the fallback
  tag, and uses containerd's `?ns=` parameter to tell registries apart.
- `serve files`, serving files, charts and a Helm repository index.
- HTTPS on both servers with `--tls-cert` and `--tls-key`; the files are read again every
  minute, so a renewed certificate is served without a restart.
- Signatures, attestations and other referrers are fetched with an image, carried by `save`
  and `load`, checked by `verify`, and pushed by `copy`.
- Registry credentials from the Docker configuration's `auths`, and servers verified against
  the built-in roots, the system certificate store or `SSL_CERT_FILE`.
- Static Linux binaries for amd64 and arm64 with a `SHA256SUMS` file, and a multi-architecture
  image, `ghcr.io/wrkode/enclave`.

[Unreleased]: https://github.com/wrkode/enclave/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/wrkode/enclave/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/wrkode/enclave/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/wrkode/enclave/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/wrkode/enclave/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/wrkode/enclave/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/wrkode/enclave/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/wrkode/enclave/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/wrkode/enclave/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/wrkode/enclave/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/wrkode/enclave/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/wrkode/enclave/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/wrkode/enclave/releases/tag/v0.2.0
