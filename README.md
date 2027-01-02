# enclave

[![ci](https://github.com/wrkode/enclave/actions/workflows/ci.yml/badge.svg)](https://github.com/wrkode/enclave/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/wrkode/enclave)](https://github.com/wrkode/enclave/releases/latest)
[![licence](https://img.shields.io/github/license/wrkode/enclave)](LICENSE)

enclave packages everything a disconnected or air-gapped site needs — container images, Helm
charts and plain files — into one content store, moves that store as a single archive, and
serves it where there is no network: as a read-only container registry and as a file server.

It is one self-contained binary with no runtime dependencies, meant to be small enough to
embed in an operating system image for an edge node.

The current release is 0.12.0. The store format is the OCI image layout, so other OCI tools
can read it. Until 1.0 the command line and the manifest format may still change; each release
lists what changed in [CHANGELOG.md](CHANGELOG.md), and
[docs/compatibility.md](docs/compatibility.md) says what 1.0 will promise to keep working.

## How it fits together

```
connected side                              disconnected side
--------------                              -----------------
enclave add / sync  ->  store  ->  enclave save  ->  site.tar.zst
                                                          |
                                         (USB stick, data diode, OS image)
                                                          |
                                   enclave load  ->  store  ->  enclave serve registry
                                                            ->  enclave serve files
```

## Install

Pick one:

- **A release binary**, static and with no dependencies, for Linux on x86_64 or ARM64:

  ```sh
  version=0.12.0
  arch=$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
  curl -LO https://github.com/wrkode/enclave/releases/download/v$version/enclave-$version-linux-$arch
  curl -LO https://github.com/wrkode/enclave/releases/download/v$version/SHA256SUMS
  sha256sum --check --ignore-missing SHA256SUMS
  sudo install -m 0755 enclave-$version-linux-$arch /usr/local/bin/enclave
  ```

- **A release binary for macOS** 11 or newer, on Apple silicon or Intel, for preparing a store
  on a workstation:

  ```sh
  version=0.12.0
  arch=$(uname -m | sed -e 's/x86_64/amd64/')
  curl -LO https://github.com/wrkode/enclave/releases/download/v$version/enclave-$version-darwin-$arch
  curl -LO https://github.com/wrkode/enclave/releases/download/v$version/SHA256SUMS
  shasum -a 256 --check --ignore-missing SHA256SUMS
  sudo install -m 0755 enclave-$version-darwin-$arch /usr/local/bin/enclave
  ```

  The macOS binaries are not signed or notarized by Apple. Downloaded with `curl` as above,
  they run as they are; downloaded with a browser, macOS refuses to open one until you remove
  the quarantine mark with `xattr -d com.apple.quarantine enclave-$version-darwin-$arch`.
  Check the checksum and the provenance (below) first.

- **The container image**, for both architectures: `ghcr.io/wrkode/enclave:0.12.0`
  (see [The container image](#the-container-image)).

- **From source**, with Rust 1.89 or newer:

  ```sh
  cargo install --locked --git https://github.com/wrkode/enclave --tag v0.12.0
  ```

Then follow [the walkthrough](#a-two-minute-walkthrough).

### Verifying a release

Each release also has an SPDX SBOM, `enclave-<version>.spdx.json`, listing the crates the
binaries are built from. The binaries, for Linux and macOS, and the image carry signed build
provenance, which the [GitHub CLI](https://cli.github.com/) checks against this repository's
release workflow:

```sh
gh attestation verify enclave-0.12.0-linux-amd64 --repo wrkode/enclave
gh attestation verify enclave-0.12.0-darwin-arm64 --repo wrkode/enclave
gh attestation verify oci://ghcr.io/wrkode/enclave:0.12.0 --repo wrkode/enclave
```

## Platforms

enclave treats x86_64 and ARM64 Linux alike. Nothing it does depends on the machine it runs
on: an image is stored with every platform it is published for unless you name some, and a
store built on one architecture is served unchanged from the other.

| What | linux/amd64 | linux/arm64 |
| --- | --- | --- |
| Format, lint, tests | CI, on an x86_64 runner | CI, on an ARM64 runner (lint and tests) |
| Static binary (musl) | CI and releases, built on an x86_64 runner | CI and releases, built on an ARM64 runner |
| Container image | `ghcr.io/wrkode/enclave` | `ghcr.io/wrkode/enclave` |

Linux is the primary target. On macOS, which is handy for preparing a store on a workstation,
CI lints, tests and builds enclave on Apple silicon and on Intel, and releases carry a binary
for each, built on a runner of that kind the same way. Other targets are expected to build from
source but are not tested.

### Release binaries

Each release has a static binary per architecture, `enclave-<version>-linux-<arch>`, and a
`SHA256SUMS` file (see [Install](#install)). The binaries have no dependencies, not even a C
library, so they run on any Linux of that architecture and can be copied straight into an
operating system image.

The macOS binaries, `enclave-<version>-darwin-amd64` and `enclave-<version>-darwin-arm64`,
link only libraries that are part of macOS, and need macOS 11 or newer. They carry the same
checksums and provenance as the Linux ones.

### The container image

`ghcr.io/wrkode/enclave` is a multi-architecture image holding only the binary and a CA
bundle. It runs as user 65532 with the store at `/store`, and its entrypoint is `enclave`.
Tags: the version for every release (`0.12.0`), and `main` and the commit hash for every push
to `main`. Use a version tag for anything you depend on; `main` moves with development.

```sh
docker run --rm -v "$PWD/store":/store -p 5000:5000 ghcr.io/wrkode/enclave:0.12.0 serve registry
```

That is the form to run as a regional mirror in a cluster: mount the store as a volume,
read-only if you like, and expose port 5000 (`serve registry`) or 8080 (`serve files`). A
volume the image's user cannot write to is fine for serving; to add content from a pod, the
volume must be writable by user or group 65532.

## Build

With a Rust toolchain, 1.89 or newer:

```sh
cargo build --release          # target/release/enclave
```

Without one, `hack/cargo.sh` runs cargo in the official Rust container and keeps the crate
cache and build output in Docker volumes (`enclave-cargo`, `enclave-rustup`,
`enclave-target`), so only `Cargo.lock` is written into the source tree:

```sh
hack/cargo.sh test
hack/cargo.sh clippy --all-targets -- -D warnings
```

To pick up a newer toolchain image, remove the `enclave-rustup` volume.

### Static binaries, for either architecture

TLS is pure Rust (rustls), so there is no OpenSSL to link and the binary can be fully static.
`hack/build-static.sh` builds it with the `Dockerfile`'s build stage, the same way CI and the
releases do, and needs only Docker:

```sh
hack/build-static.sh               # this machine's architecture
hack/build-static.sh amd64 arm64   # both
```

The results are `dist/enclave-<version>-linux-<arch>` and `dist/SHA256SUMS` (set
`ENCLAVE_DIST` for another directory). The architecture that is not this machine's is built
under Docker's emulation, so you do not need both kinds of machine. On an Apple Silicon Mac
a first build takes about 35 seconds for arm64 and about a minute and a half for amd64.

To build the image itself:

```sh
docker build -t enclave .                                  # this machine's architecture
docker build --platform linux/amd64 -t enclave:amd64 .     # the other one, emulated
```

With a Rust toolchain and a musl C compiler (`musl-tools` on Debian and Ubuntu) the static
binary can also be built directly:

```sh
rustup target add x86_64-unknown-linux-musl      # or aarch64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## A two-minute walkthrough

On a machine with network access:

```sh
# Images: every platform by default, or only the ones you name.
enclave add image registry.k8s.io/pause:3.10
enclave add image busybox:1.36 --platform linux/arm64 --platform linux/amd64

# Charts: from a classic repository or from a registry.
enclave add chart metrics-server --repo https://kubernetes-sigs.github.io/metrics-server/
enclave add chart podinfo --repo oci://ghcr.io/stefanprodan/charts --version 6.9.4 --add-images

# Files: a local path or a URL.
enclave add file ./install.sh
enclave add file https://example.com/downloads/rootfs.squashfs --name rootfs.squashfs

enclave list
enclave verify
enclave save -o site.tar.zst
```

Carry `site.tar.zst` across. On the disconnected side:

```sh
enclave load site.tar.zst
enclave serve registry --listen 0.0.0.0:5000 &
enclave serve files --listen 0.0.0.0:8080 &

docker pull localhost:5000/library/busybox:1.36
helm pull oci://localhost:5000/podinfo --plain-http
helm pull metrics-server --repo http://localhost:8080
curl -O http://localhost:8080/install.sh
```

The store lives in `./store` unless `--store <dir>` or `ENCLAVE_STORE` says otherwise. Up to
four blobs are downloaded at once, and `sync` adds up to four items at once; `--jobs <n>` or
`ENCLAVE_JOBS` changes both, from 1 to 64.

## Commands

| Command | What it does |
| --- | --- |
| `enclave add image <ref> [--platform os/arch[/variant]]... [--no-signatures] [--plain-http]` | Pulls an image by tag or digest. Keeps all platforms unless `--platform` is given; `x86_64` and `aarch64` are read as `amd64` and `arm64`. Also stores what refers to the image, such as its signatures; `--no-signatures` skips that. |
| `enclave add chart <name> --repo <url> [--version v] [--add-images] [--platform ...] [--no-signatures]` | Fetches a chart from a classic repository (`https://...`) or a registry (`oci://...`). Without `--version`, takes the highest stable release. From a registry, also stores what refers to the chart, such as its signatures; `--no-signatures` skips that, for the chart and for the images it finds. |
| `enclave add file <path or url> [--name n]` | Stores a file under a flat name. |
| `enclave sync -f manifest.yaml [--prune]` | Adds everything a content manifest lists. With `--prune`, then removes what it doesn't list and the blobs only that used, unless something failed to sync. |
| `enclave list [-o json]` | Name, kind, digest, size and platforms of every item, and how many referrers an image or chart has. |
| `enclave remove <name>` | Removes an item and deletes the blobs nothing else uses. |
| `enclave verify` | Re-hashes every blob and checks that every reference resolves. Exits non-zero on any problem. |
| `enclave save -o <archive>` | Writes the whole store as one tar+zstd archive. |
| `enclave load <archive>` | Merges an archive into the store. |
| `enclave serve registry [--listen 0.0.0.0:5000] [--log-requests] [--tls-cert crt --tls-key key [--client-ca ca [--client-crl crl]]]` | A read-only OCI registry over the store. |
| `enclave serve files [--listen 0.0.0.0:8080] [--log-requests] [--tls-cert crt --tls-key key [--client-ca ca [--client-crl crl]]]` | Files by name, charts as `<name>-<version>.tgz`, a Helm repository index at `/index.yaml`, and a plain listing at `/`. |
| `enclave extract <name> -o <dir> [--platform os/arch[/variant]]` | Writes a stored file or chart back to disk, or unpacks an image's filesystem into an empty directory. |
| `enclave copy --to <host[:port][/prefix]> [--plain-http]` | Pushes everything to another registry, referrers after the images they are about. |

`add`, `sync`, `load` and `verify` also take `--policy <file>` (or `ENCLAVE_POLICY`); see
[Verifying signatures](#verifying-signatures).

`remove` and `extract` accept an item's full name as `list` prints it, an image the way you
would pull it (`busybox:1.36`, `library/busybox:1.36`), or a chart name when only one version
is stored.

### Unpacking an image

`enclave extract <image> -o <dir>` writes the filesystem a container of the image would start
from: its layers applied in order, with the files they delete removed. The directory must be
empty or not exist yet. When the store holds more than one platform of the image, choose one
with `--platform`; there is no default taken from the machine enclave runs on.

```sh
enclave extract alpine:3.21 --platform linux/arm64 -o rootfs
```

Each layer's digest is checked as it is read, and a failure leaves the directory empty. Paths
in a layer that point outside the image are refused, and symbolic links are followed as the
image would see them, so nothing is written outside the directory. File owners from the image
are applied only when enclave runs as root; otherwise the files belong to the user running it,
and setuid and setgid bits are left off. Device files and named pipes are not created, and are
listed as warnings.

### Finding a chart's images

`--add-images` adds the images a chart deploys. It reads the `helm.sh/images` annotation in
`Chart.yaml`, and, when a `helm` binary is on `PATH`, also runs `helm template` on the chart
with its default values and collects every `image:` in the rendered manifests. Without helm it
says that only the annotation was used. Images that only appear with non-default values are
not found either way; list those in the manifest.

## The content manifest

`enclave sync -f site.yaml` brings the store up to what the file lists. It is idempotent:
items already in the store, complete, are not fetched again. For an image already stored, the
registry is only asked whether signatures or other referrers were added since, and new ones are
stored; without network, that is a warning and the image stays as it is. One failing item is
reported and does not stop the rest. Several items are added at once, and
the result lists them in the file's order.

```yaml
apiVersion: enclave.wrkode.dev/v1alpha1
kind: ContentManifest
metadata:
  name: site-a                      # optional
spec:
  images:
    - ref: registry.k8s.io/pause:3.10
      platforms: [linux/amd64, linux/arm64]   # optional, default: all
      signatures: true                        # optional, default: true; false also skips referrers
    - ref: ghcr.io/org/app@sha256:...         # digests work too
  charts:
    - name: metrics-server
      repo: https://kubernetes-sigs.github.io/metrics-server/
      version: 3.14.0                         # optional, default: highest stable
    - name: podinfo
      repo: oci://ghcr.io/stefanprodan/charts
      addImages: true                         # optional, default: false
      platforms: [linux/arm64]                # for the images addImages finds
      signatures: true                        # optional, default: true; for the chart and its images
  files:
    - path: ./bin/install.sh                  # relative to the manifest
      name: install.sh                        # optional, default: last path segment
    - url: https://example.com/downloads/rootfs.squashfs
```

Every item also takes `plainHttp: true` for sources without TLS. Unknown fields are errors,
and the whole file is checked before anything is fetched.

## Serving images to a cluster

Images are served under their repository path, without the registry they came from:

| Added as | Pull as |
| --- | --- |
| `docker.io/library/busybox:1.36` | `<host>:5000/library/busybox:1.36` |
| `registry.k8s.io/pause:3.10` | `<host>:5000/pause:3.10` |
| `ghcr.io/org/app:v1` | `<host>:5000/org/app:v1` |

That is the shape a registry mirror is asked for, so workloads keep their original image
names. For containerd, with `config_path = "/etc/containerd/certs.d"` set in its registry
configuration, add one file per upstream registry:

```toml
# /etc/containerd/certs.d/docker.io/hosts.toml
server = "https://registry-1.docker.io"

[host."http://10.0.0.10:5000"]
  capabilities = ["pull", "resolve"]
```

or one catch-all for every registry:

```toml
# /etc/containerd/certs.d/_default/hosts.toml
[host."http://10.0.0.10:5000"]
  capabilities = ["pull", "resolve"]
```

containerd adds `?ns=<original registry>` to each request. When two registries hold an image
with the same path, enclave uses that to pick the right one. The full name also works as a
path (`<host>:5000/ghcr.io/org/app:v1`).

Charts are served under their chart name, and files under `files/<lowercased name>:latest`.

## Signatures and referrers

A signature, an attestation or a bill of materials is attached to an image in a registry
either as a *referrer* — an artifact that names the image as its subject, which is what
cosign 3 writes — or, the older way, under the tag `sha256-<digest>.sig`. `enclave add image`
fetches both kinds for the image and for each platform it keeps, whether the source registry
has the referrers API or only the fallback tag `sha256-<digest>`. A referrer that is an image
index, such as one artifact per platform under a single subject, comes with the manifests it
lists. `sync` looks again for an image it already has, so an image signed after it was added
gets its signature on the next `sync`.

A chart from a registry (`oci://...`) gets the same treatment: `add chart` and `sync` store
its signature under the `.sig` tag and its referrers, and `sync` looks again for a chart it
already has. They are filed with the chart and served under the chart's name, so `cosign
verify` works against `<host>:5000/<chart>:<version>` as against the original repository. A
chart from a classic repository has neither: enclave builds its OCI manifest itself, so
nothing upstream names that digest.

They travel with the image or chart: `save` and `load` carry them, `verify` checks them,
`remove` takes them away with it, and `copy` pushes them, maintaining the fallback tag on a
destination without the API. `list` shows the count on the image's or chart's row; `list -o
json` has an entry for each, with its `subject` and `artifactType`.

`serve registry` answers the referrers API and the fallback tag, so a signature is verified
against the mirror exactly as against the original registry:

```sh
cosign verify --key cosign.pub <host>:5000/org/app@sha256:...
```

(with `--allow-http-registry` while the mirror speaks plain HTTP, and whatever transparency
log options the signature was made with).

## Verifying signatures

By default enclave carries signatures without judging them. A site that wants it to refuse
images and charts that are not signed gives it a verification policy, with `--policy <file>`
or `ENCLAVE_POLICY`:

```yaml
apiVersion: enclave.wrkode.dev/v1alpha1
kind: VerificationPolicy
spec:
  images:
    - match: "ghcr.io/example/*"        # the image's registry and repository; * is any text
      keys: [keys/release.pub]          # signed with `cosign sign --key`
    - match: "registry.k8s.io/*"
      identities:                       # signed keyless, through Sigstore
        - issuer: https://accounts.google.com
          subject: krel-trust@k8s-releng-prod.iam.gserviceaccount.com
    - match: "ghcr.io/wrkode/enclave"
      identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: "https://github.com/wrkode/enclave/.github/workflows/image.yml@refs/tags/v*"
      attestations: ["https://slsa.dev/provenance/v1"]   # also accept these attestations
  charts:                               # optional; without it, charts are not checked
    - match: "podinfo"                  # the chart's name; * is any text
      identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: "https://github.com/stefanprodan/podinfo/*"
  unmatched: refuse                     # what no rule matches; or allow. Default: refuse
  # trustedRoot: sigstore/trusted_root.json   # default: Sigstore's public root, built in
```

Rules under `images` are matched against an image's registry and repository, rules under
`charts` against a chart's name. The first rule whose `match` fits decides, and one signature
that satisfies it is enough. A policy without `charts` leaves charts unchecked, whatever
`unmatched` says. Key files and the trusted root are read relative to the policy.

- `add image`, `add chart`, the images `add chart --add-images` finds, and `sync` check each
  image and chart before it is recorded. One that fails is not added, and `sync` reports it
  as failed. One already stored is checked too, against the signatures stored with it, so a
  second `sync` works without network; if it fails, it is reported and stays stored.
- A chart from a classic repository has no signatures, so a rule that matches it refuses it,
  before anything is downloaded. It passes only when no rule matches it and `unmatched` is
  `allow`.
- `load` refuses the whole archive if any image or chart in it fails, and records nothing.
- `verify --policy <file>` checks every stored image and chart, in addition to the blobs.

A signature counts when it is one of these:

- A cosign signature under the `.sig` tag, made with a key or keyless, which is what cosign 2
  writes.
- A Sigstore bundle stored as a referrer, which is what cosign 3 writes, made with a key or
  keyless. A bundle holding an attestation counts only when the rule lists its predicate
  type under `attestations`.

For a keyless signature, enclave checks the certificate's chain to a Fulcio authority of the
trusted root at the time the signature was made, its certificate transparency timestamp, and
that the transparency log recorded this very signature. That time comes from the log's
signed entry timestamp, from RFC 3161 timestamps by a timestamp authority of the trusted
root, or from both; every one the bundle carries must verify, and the certificate must have
been valid at each. A log that does not sign times (Rekor v2) must give an inclusion proof and
a checkpoint signed by the log, and the bundle a timestamp; with a log that does, they are
checked when present. The issuer must match exactly; the subject may use `*`.

The built-in trusted root is Sigstore's public one as of this release. For a private Sigstore
deployment, or a newer root, point `trustedRoot` at a `trusted_root.json` obtained through a
TUF client such as `cosign initialize`, which writes it under `~/.sigstore/root/`.

## Credentials and certificates

Credentials come from the Docker client configuration, `~/.docker/config.json` (or
`$DOCKER_CONFIG/config.json`), as `docker login` writes it. When a registry asks for them:

1. The credential helper named for it under `credHelpers`, or else the one named by
   `credsStore`, is run as `docker-credential-<name> get`, once per registry and command.
2. When no helper is named, it is not installed, or it has nothing for the registry, the
   registry's entry under `auths` is used: a user name and password, or an identity token.
3. Without either, enclave carries on without credentials, which is enough for public content.

A helper that fails, or does not answer within a minute, stops the command with its message.
A configured helper that is not installed is reported once when the command starts.
Credentials are sent only to the registry they belong to or to the token endpoint it names,
and are never printed.

With `--tls-cert` and `--tls-key` (or `ENCLAVE_TLS_CERT` and `ENCLAVE_TLS_KEY`), both PEM, a
server speaks HTTPS instead of plain HTTP. It reads both files again every minute, so a renewed
certificate is served without a restart; if they can't be read then, such as midway through a
renewal, it keeps the one it has and tries again a minute later.

### Client certificates

Where the network alone should not decide who may read the store, add `--client-ca` (or
`ENCLAVE_CLIENT_CA`), a PEM file with one or more CA certificates. A server with it completes
the TLS handshake only with clients that present a certificate issued by one of them; others
are refused before any request is read. A certificate that states what it is meant for must
include client authentication. `--client-crl` (or `ENCLAVE_CLIENT_CRL`) adds PEM certificate
revocation lists, so that a single certificate, such as one from a retired node, can be
refused while the others go on working. Both files are read again every minute, like the
server certificate, so a new list takes effect without a restart.

```sh
enclave serve registry --tls-cert tls.crt --tls-key tls.key \
  --client-ca clients-ca.pem --client-crl clients.crl
```

containerd presents a client certificate per mirror in `hosts.toml`:

```toml
# /etc/containerd/certs.d/_default/hosts.toml
[host."https://10.0.0.10:5000"]
  capabilities = ["pull", "resolve"]
  ca = "/etc/containerd/certs.d/enclave/ca.crt"
  client = [["/etc/containerd/certs.d/enclave/node.crt", "/etc/containerd/certs.d/enclave/node.key"]]
```

Docker reads `client.cert` and `client.key` from `/etc/docker/certs.d/<host>:<port>/`, and
Helm takes `--cert-file` and `--key-file` for a chart repository served by `serve files`.

HTTPS servers are verified against the public certificate authorities built into the binary
and, in addition, against the operating system's certificate store. For a registry or
repository signed by a private authority, add that authority to the system store, or point
`SSL_CERT_FILE` at a PEM file containing it.

## Limits of this version

- Without `--client-ca`, the servers do no authentication: anyone who can reach them can read
  everything in the store. With it, a client is either let in to everything or refused; there
  is no access per item, and requests are not logged with the client's identity.
- Commands that change the store run one at a time: a second `add`, `sync`, `remove` or `load`
  on the same store waits for the first to finish. `verify`, `save`, `extract` and `copy` wait
  for such a command too, and it waits for them. The servers and `list` never wait. The waits
  rely on file locking, which network file systems may not provide.
- Blobs are downloaded several at once, and so are the items of a `sync`, but the images a
  chart deploys are added one after another. An interrupted download of an image blob, or of a
  chart whose repository index gives its digest, continues from where it stopped, in the same
  run or the next; a file added from a URL starts again from zero, because its digest is not
  known in advance.
- Without a policy, signatures and other referrers are stored and served, not verified. With
  one, certificates are not checked for revocation, and a Rekor v2 entry must be of the
  hashedrekord kind, which is how Rekor v2 logs envelopes too. A signature made with a key is checked against the key alone; a
  transparency log entry next to it is neither required nor checked. Helm provenance files
  (`.prov`) are not fetched or checked.
- An image refused by a policy leaves its downloaded blobs in the store, unreferenced, until
  `remove` or `sync --prune` next collects garbage.
- Referrers are looked up one level deep, for the image and its kept platform manifests, or
  for a chart from a registry, when it is added and each time `sync` finds it already stored.
  Referrers of referrers are not followed, and a referrer that is an index may list manifests
  but not further indexes. The images a chart deploys are looked at again only by `add
  chart`, not by a `sync` that finds the chart already stored. The older `.sig` tag is looked
  up for an image's top-level digest and for a chart from a registry only.
- An image added with `--platform` keeps its original index, so its digest and signature stay
  valid. Only the image manifests and layers of the other platforms are left out; index
  entries that name no platform, such as build attestations, are all kept because container
  runtimes fetch them. `copy` cannot push such an image to a registry that insists on every
  entry of the index being present.
- A client that fetches every platform its host can run needs all of them in the filter. The
  kubelet (through CRI) and Docker pull only the best match, so one platform is enough for
  them. containerd's own `ctr images pull` also asks for `linux/386` on an amd64 host, and for
  the older arm variants on an arm64 host.
- Docker schema 1 manifests are not supported. Layers hosted outside the registry
  (foreign layers) are skipped with a warning.
- Unpacking an image does not apply extended attributes, such as file capabilities, and does
  not create device files. On a file system that ignores case, as macOS does by default, two
  names in an image that differ only in case end up as one file.
- `sync` removes items only when asked with `--prune`, and then only if every listed item
  synced.

Some of these are planned to change; see [ROADMAP.md](ROADMAP.md).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The integration tests start enclave's own servers on loopback ports and need no internet.
One test runs a real `helm template` and skips itself when helm is not installed.
`docs/design.md` describes the store layout and the security properties.

## Contributing and security

Issues and pull requests are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build,
test and send a change. Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md), and not in a public issue.

[ROADMAP.md](ROADMAP.md) lists what is planned next and what is not planned.

## Licence

Apache-2.0. See `LICENSE`.
