# Design

enclave is written from the public specifications it implements: the OCI image specification
(including the image layout), the OCI distribution specification, the Helm chart repository
and OCI chart conventions, and the cosign convention for storing signatures next to images.

## The store

The store is a directory in OCI image layout form:

```
store/
  oci-layout               {"imageLayoutVersion":"1.0.0"}
  index.json               one descriptor per stored item
  blobs/sha256/<hex>       every manifest, config and layer, named by its digest
  tmp/                     in-flight writes; created on demand, emptied by garbage collection
```

Everything is content-addressed, so content shared between items (a base layer, the same
chart fetched twice) is stored once.

### Writes

A blob is written to a file under `tmp/`, hashed as it is written, flushed to disk, and only
then renamed to `blobs/sha256/<hex>`. The rename happens only if the digest, and the size when
one is known, match what the caller expected. A crash therefore leaves either a complete,
verified blob or a stray temporary file, never a partial blob under a digest name.

A download whose digest is known in advance (image blobs, and charts whose repository index
gives a digest) is written to `tmp/partial/<hex>` instead, a name that outlives the command.
If the connection fails, the download continues from the bytes already there with an HTTP
`Range` request: up to three more times in the same run, and again in a later run, which
hashes the kept bytes before asking for the rest. A server that ignores the range sends the
whole blob, and the bytes already kept are skipped. Only the final digest decides: kept bytes
that do not match are deleted and the blob is downloaded once more from the start. Garbage
collection empties `tmp/`, partial downloads included.

`index.json` is replaced the same way: written to a temporary file, flushed, renamed.

Content goes in bottom-up: layers and configs first, then the manifest that refers to them,
then the index entry. An entry in `index.json` therefore always points at complete content,
unless files are later damaged or deleted, which `enclave verify` detects.

Commands that change the store (`add`, `sync`, `remove` and `load`) hold its write lock for
their whole run: an exclusive lock on the file `enclave.lock` in the store's root. A second
such command says it is waiting and starts when the first ends, so two writers never lose each
other's update to `index.json`, and garbage collection never deletes a blob, or a temporary
file under `tmp/`, that another command is still writing. A new store is created only after
the lock is taken. The lock file stays in place; the operating system releases the lock when
the command ends, however it ends.

Commands that read many blobs (`verify`, `save`, `extract` and `copy`) take the same lock
shared. They run alongside each other, but not alongside a command that changes the store:
each waits for the other, so a removal never deletes a blob one of them is about to read.
Readers never write, so they work from read-only media: when the store has no lock file, or
the file system cannot lock it, they read without the lock. `list` reads `index.json` once,
and the servers run for as long as they are needed, so neither takes the lock; every change is
an atomic rename, so they always see a whole `index.json`.

### Removal

`remove` and `sync --prune` first take entries out of `index.json`, then the signatures and
referrers whose subject no image of the same repository, or the chart they are filed with,
still holds, and then collect
garbage: every blob that no remaining entry reaches is deleted. `sync --prune` keeps exactly
the images, charts and files the manifest lists, and removes nothing when any item failed to
sync, so a partial fetch never deletes content that is still wanted.

### Index entries

Each top-level descriptor in `index.json` carries two annotations:

| Annotation | Meaning |
| --- | --- |
| `org.opencontainers.image.ref.name` | The item's name, unique in the store. |
| `dev.wrkode.enclave.kind` | `image`, `chart`, `file`, `signature` or `referrer`. |

and, depending on the kind:

| Annotation | Meaning |
| --- | --- |
| `dev.wrkode.enclave.platforms` | The platform filter an image was added with, comma-separated. Absent when every platform is kept. |
| `dev.wrkode.enclave.subject` | On a signature or referrer, the digest of the manifest it is about. |
| `dev.wrkode.enclave.chart.name`, `dev.wrkode.enclave.chart.version` | On a chart, its name and its version as written in `Chart.yaml`. On a referrer of a chart, the chart's name alone. |

Entries written by other tools have no kind annotation and are treated as images.

A kind annotation this release does not know was written by a newer release of enclave, which
may need content this release cannot find. Such an entry is read: `list` shows its kind as
recorded, `verify` checks the blobs it can reach, and `save` archives it. It is not served,
extracted or copied; `copy` skips it with a warning. Nothing changes a store that holds one:
`add`, `sync`, `remove` and `load` stop before doing any work, and, whatever calls them,
rewriting `index.json` and collecting garbage refuse too. `load` also refuses an archive that
holds one, as soon as it reads the archive's `index.json`, which `save` writes before the
blobs.

### Names

| Kind | Name | Example |
| --- | --- | --- |
| image | The fully qualified reference | `docker.io/library/busybox:1.36`, `ghcr.io/org/app@sha256:...` |
| signature | The image repository, or the chart's name, with the signature tag | `registry.k8s.io/pause:sha256-<hex>.sig`, `podinfo:sha256-<hex>.sig` |
| referrer | The repository it was fetched from, with the referrer's own digest | `ghcr.io/org/app@sha256:...` |
| chart | `<chart>:<version>` with `+` written as `_` | `podinfo:6.9.4`, `demo:1.2.3_build.5` |
| file | A single flat file name | `rootfs.squashfs` |

Image references are normalised the way container runtimes do it: a bare name belongs to
Docker Hub's `library/` namespace, Docker Hub's host aliases fold into `docker.io`, and the
tag defaults to `latest` when there is neither tag nor digest. The name shapes of images,
charts and files cannot collide: an image name always has a slash, a chart name always has a
colon and no slash, and a file name has neither. Signatures and referrers are named like
images, by a tag or a digest no image carries.

File names are restricted to letters, digits and `. _ + -`, starting with a letter or digit,
because they become file names on extraction and URL paths when served.

## How each kind maps to OCI

### Images

The manifest the registry returns is stored byte for byte, so the image keeps its digest.
Both OCI and Docker v2 schema 2 media types are accepted, for single manifests and for
indexes (manifest lists).

For an index, every manifest it lists and its blobs are fetched, unless `--platform` narrows
the selection. A narrowed image still stores the original index unchanged and records the
filter in the `dev.wrkode.enclave.platforms` annotation of its entry. The digest by which
the image is known, and any signature over it, stay valid.

The platform manifests are fetched first, then all their blobs, several at once, each digest
once, and then each manifest is stored: as everywhere in the store, a manifest goes in only
after everything it refers to. How many downloads run at once is one limit for the whole
command (`--jobs`, four by default), shared by images, signatures, referrers and charts.

`sync` adds as many items at once as that limit, starting them in the order the manifest
lists them and reporting them in that order. Inside the process, each rewrite of `index.json`
reads, changes and writes the file while holding a lock, so items finishing together keep each
other's entries. Two items that would change the same entry, such as one image listed twice
with different platforms, take turns in the order they asked, so the second sees what the
first stored and widens its platforms instead of replacing them.

A filter drops only the index entries that name a concrete platform it does not select.
Everything else is kept with all of its blobs:

- the manifests whose platform the filter selects, and
- every entry that names no concrete platform: no `platform` at all, or the placeholder
  `unknown/unknown`. Image builders publish build attestations this way, one per platform
  manifest. Container runtime clients differ in which of them they fetch — some only the one
  for the platform they pull, some all of them — and fail the pull on any that is missing,
  so all are kept, including those that describe a platform that was dropped. They are small.

The manifests of the other platforms, with their configs and layers, are absent on purpose.
`verify`, `save`, `load`, garbage collection and the registry server all apply this one rule
(`Index::kept`), so an absent entry is neither a problem nor served, and a missing entry that
the rule keeps is a problem. `list` shows the selected platforms only. Adding the same image
again with another platform widens the filter. A filter that selects no concrete platform of
the index is an error, even when the index has entries without one.

For a single manifest pulled with a filter, the platform is read from the image config and
compared.

### Signatures and other referrers

Things that are about an image — signatures, attestations, bills of materials — are attached
to it in one of two ways, and both are carried.

**Referrers.** The current way is an artifact whose manifest has a `subject` field naming the
image's digest. A registry lists them through the referrers API,
`GET /v2/<name>/referrers/<digest>`; a registry without that API keeps the same listing as an
image index under the tag `sha256-<hex of the digest>`, which clients maintain when they
push. After an image is stored, enclave asks for the referrers of the image as a whole and of
each platform manifest it keeps: the API first, and the tag when the API is not there. (A
registry that does not have the API answers 404, or another client error for a path it does
not know; refusals and server errors are reported instead.) Index entries without a platform
are not asked about.

Each listed manifest is fetched by digest, and stored only if it names that subject itself:
a listing is a claim, the manifest is the fact. It becomes an entry of kind `referrer`, named
by its repository and digest, with the subject recorded in an annotation. Its config and
layers are stored like any other blobs. A referrer may also be an image index that names the
subject, such as one artifact per platform attached at once; the manifests it lists are
fetched and stored with their blobs before it, and like an image index it may not list
further indexes. Lookup goes one level deep: referrers of referrers are not followed.

**Charts.** A chart pulled from a registry keeps its manifest byte for byte, so it has the
digest it has upstream and its signature and referrers still name it. They are looked up in
the chart's repository the same way, when the chart is added and when `sync` finds it already
stored, and filed with the chart: the entry carries the chart's name in
`dev.wrkode.enclave.chart.name`, which makes the registry serve it, and `copy` push it, under
the chart's name rather than the repository it came from. A chart from a classic repository
gets a manifest built by enclave, which nothing upstream refers to, so it is not asked about.

**The older signature tag.** Signatures made before referrers existed are plain artifacts
under the tag `sha256-<hex of the image digest>.sig`, with no `subject`. That tag is still
looked up, for an image's top-level digest and for a chart from a registry, and stored as an
entry of kind `signature` served under the same tag.

For both, nothing found is normal and silent, and a failure to fetch is a warning that does
not fail the image or chart. `--no-signatures`, or `signatures: false` in a manifest, skips
both; on a chart it applies to the chart and to the images it finds.

**Signed later.** A signature is often made after the image is published, so an image that
`sync` (or `add chart` for the images it finds) finds already stored is asked about again:
the signature tag of its top-level digest, and the referrers of the image and of each platform
manifest the store holds for it. A chart from a registry is asked about the same way. Only what the store does not hold yet is fetched, and only a
signature or referrer that is new is reported. The signature tag is asked first; when that
request fails, for example because the registry cannot be reached, a single warning is given
and the referrers are not asked about, so a second run of `sync` without network still
succeeds.

Signatures and referrers belong to their subject. They are ordinary index entries, so
archives carry them and `verify` checks them, and they are removed when no image entry of the
same repository, or for a chart's signature and referrers no chart of that name, holds their
subject any more: when the image or chart is removed, or when its tag or version is added again and now
names another digest. With a platform filter, the referrers of the index and of the kept
platforms are stored, and those of the platforms left out are not. `list` counts referrers on
the image's or chart's row and gives each its own entry in `-o json`.

By default enclave does not verify signatures; it carries them so that the disconnected side
can. With a verification policy it also checks them, as described next.

### Verification

A policy is a list of rules for images, matched against an image's registry and repository,
and optionally a list of rules for charts, matched against a chart's name. The first rule
that matches decides, and an image or chart no rule matches is refused unless the policy
allows it. A policy without rules for charts leaves charts unchecked. A rule lists public
keys, identities (an OIDC issuer and a certificate subject), or both, and optionally
attestation predicate types it accepts besides signatures.

Charts are matched by name rather than by where they came from, because the name is how the
store knows a chart: two charts of the same name and version cannot both be stored, and the
chart is served under that name. The source is not recorded, and a chart loaded from an
archive has none to match.

The candidates are the signature and referrer entries whose subject is the image's or chart's
own digest (signatures of single platforms do not count). Two formats are read: the older
cosign one, where each layer of the `.sig` manifest is a payload naming the digest with the
signature, and for keyless signing the certificate and Rekor entry, in annotations; and
Sigstore bundles, holding a DSSE envelope with an in-toto statement whose subject is the
digest, or a signature over the manifest itself. A key signature passes when one
of the rule's keys verifies it (ECDSA P-256 or P-384, Ed25519, or RSA).

A keyless signature needs a trustworthy time at which it was made, because the certificate
is valid for ten minutes. Two things can vouch for one, and a bundle may carry both:

- the Rekor entry's signed entry timestamp, which verifies with a log key of the trusted
  root that was valid at the recorded time (Rekor v1);
- RFC 3161 timestamps over the signature bytes, each signed by a certificate that chains, as
  of the time it gives, to a timestamp authority of the trusted root valid at that time, with
  the timestamping purpose; its signed attributes must hold the digest of its content.

Every timestamp in the bundle must verify; one that does not refuses the signature even when
the log's own time would do. A log that does not sign times (Rekor v2) gives none, so the
bundle must carry a timestamp, the log's key must have been valid at each timestamped time,
and the entry's inclusion proof is required. Then a keyless signature passes when all of
these hold:

- the inclusion proof, required for Rekor v2 and checked when present otherwise, leads to the
  root hash of a checkpoint signed by the same log;
- the entry's body is about this signature: the same digest, signature and certificate.
  Rekor v2 bodies (`apiVersion` 0.0.2) hold them in binary form; Rekor v2 logs an envelope as
  a hashedrekord over its pre-authentication encoding, its own kind for envelopes being
  deprecated;
- the certificate chains to a Fulcio authority of the trusted root that was valid at each
  vouched-for time, with the code-signing purpose, checked as of that time by rustls-webpki;
- one of its certificate transparency timestamps verifies with a CT log of the trusted root;
- the certificate's key verifies the signature;
- its issuer extension equals a rule identity's issuer and one of its email or URI subject
  names matches that identity's subject.

When an image or a chart from a registry is added, its signatures and referrers are fetched
first, their blobs stored, and the check made; only then are it and its signature entries
written to the index, in one update. A refused image or chart therefore leaves no entry
behind. A chart from a classic repository has no signatures, so the policy decides on its name
before anything is downloaded: it passes only when no rule for charts matches it and the
policy allows what no rule matches. `load` checks every image and chart of the incoming index
the same way before merging it.

The DER needed for keys, certificate fields and timestamps (`verify::timestamp`, which reads
the CMS signed data and timestamp information of RFC 3161 and 5652) is read by a small strict
reader in `verify::der`; chain validation and signature algorithms come from rustls-webpki and ring,
which the TLS stack already brings in.

### Charts

A chart is an OCI artifact with Helm's media types:

- config: `application/vnd.cncf.helm.config.v1+json`, the content of `Chart.yaml` as JSON
- layer: `application/vnd.cncf.helm.chart.content.v1.tar+gzip`, the packaged chart

A chart pulled from a registry keeps its manifest byte for byte. A chart downloaded from a
classic repository is wrapped in a manifest built here, with no timestamps, so the same
archive always produces the same digest. When the repository index lists a digest for the
archive, the download is checked against it.

### Unpacking

`extract` on an image writes one platform's filesystem into an empty directory. The
platform is the only one the store holds, or the one `--platform` names; an index with several
stored platforms and no choice is an error that lists them. The layers are applied in order.
Each is decompressed according to its first bytes (gzip, zstd or none, as runtimes do) and
hashed as it is read; a mismatch fails the command.

Whiteouts follow the OCI layer format: `.wh.<name>` removes `<name>` from the layers below,
and `.wh..wh..opq` empties its directory of what the layers below put there, keeping what the
same layer adds. A new file replaces whatever was at its path, including a symbolic link,
which is removed rather than written through.

Nothing is written outside the directory. A path in a layer that contains `..` is refused, as
is a hard link to such a path. Directories on the way to an entry are resolved one component
at a time, following symbolic links the way the image would see them: an absolute target
starts again from the image's root and `..` stops there. Directories keep their owner's write
permission until the end, when the modes from the image are applied deepest first. Owners are
applied while the process is allowed to change them, which means as root; otherwise setuid
and setgid bits are dropped, because they would apply to the wrong owner. Device files and
named pipes are skipped and reported. On failure, everything written is removed again.

### Files

A file is an OCI artifact with `artifactType` `application/vnd.wrkode.enclave.file.v1`, the
empty config (`application/vnd.oci.empty.v1+json`), and one layer of media type
`application/vnd.wrkode.enclave.file.layer.v1` holding the bytes as they are, annotated with
`org.opencontainers.image.title`.

## The archive

`enclave save` writes a tar stream compressed with zstd, containing `oci-layout`,
`index.json`, and every blob reachable from the index, in digest order. Ownership, mode and
modification time are fixed, so saving an unchanged store twice gives identical bytes. A store
with missing blobs is not archived. The archive is written under a temporary name and renamed
when complete.

`enclave load` treats the archive as untrusted input:

- Members are matched against an allow-list: `oci-layout`, `index.json`,
  `blobs/sha256/<64 hex digits>`, and the two directories. Anything else fails the load —
  including absolute paths, `..`, links, devices, and files outside the layout. No path from
  the archive is ever joined onto the store directory; a blob's location is computed from its
  parsed digest.
- Each blob is hashed while it is written and is kept only if the digest matches its name.
- The incoming `index.json` is merged only after every entry in it is complete in the store.
  Until then nothing refers to the new blobs, so a failed load can be cleaned up with a
  garbage collection.

Loading into a store that already has content merges: entries with the same name are
replaced, everything else is kept, and blobs already present are not rewritten.

## The registry server

`enclave serve registry` implements the pull side of the distribution API:

| Request | Answer |
| --- | --- |
| `GET /v2/` | `200`, with `Docker-Distribution-API-Version: registry/2.0` |
| `GET`, `HEAD /v2/<name>/manifests/<tag or digest>` | The stored bytes, with the recorded media type as `Content-Type` and `Docker-Content-Digest` |
| `GET`, `HEAD /v2/<name>/blobs/<digest>` | The blob, with single-range `Range` support (`206`, `416`) |
| `GET /v2/<name>/tags/list` | Tags, with `n` and `last` |
| `GET`, `HEAD /v2/<name>/referrers/<digest>` | An image index listing the stored referrers of that digest, empty when there are none; `?artifactType=` filters it and is acknowledged with `OCI-Filters-Applied: artifactType` |
| `GET`, `HEAD /v2/<name>/manifests/sha256-<hex>` | The same listing under the fallback tag, for clients that do not use the API; `404` when nothing refers to the digest |
| `GET /v2/_catalog` | Repository names |
| any other method | `405` with the `UNSUPPORTED` error document and `Allow: GET, HEAD` |

Errors use the specification's JSON form with `NAME_UNKNOWN`, `MANIFEST_UNKNOWN`,
`BLOB_UNKNOWN` and `DIGEST_INVALID`.

A repository name maps to store entries as follows. Images, signatures and referrers are
served under their repository path without the registry host, and also under the full name including the
host. When a request carries the `ns` parameter that containerd sends to mirrors, and several
registries hold the same path, the entries from that registry are used. Charts and their
referrers are served under the chart name, and files under `files/<lowercased name>` with the
tag `latest`.

A manifest is served by digest only if it belongs to the repository in the request: the
entry itself, or a platform manifest listed in its index and present in the store.

Referrer listings are not stored. They are generated from the referrer entries of the
repository on each request, ordered by digest, so the API, the fallback tag and a request for
the listing by its own digest all return the same bytes. Each descriptor carries the
referrer's `artifactType` (for a manifest, its config media type when it names none) and its
annotations. The fallback tags do not appear in the tag list.

A blob is served by digest to any repository name the store knows. The store is one trust
domain: whoever can reach the server can pull everything in it.

`index.json` is read on each request, so content added while the server runs is served
without a restart.

## The file server

`enclave serve files` builds a catalogue from the index — each stored file under its name,
each chart as `<name>-<version>.tgz` — and answers a request by looking the requested name up
in that catalogue. A request path is never turned into a file system path. `GET /` lists the
catalogue as `name<TAB>size<TAB>digest` lines, and `GET /index.yaml` is a Helm repository
index over the stored charts, so the server can be used with `helm pull --repo`.

## Security notes

- **Digest verification.** Every blob entering the store, from a registry, a download, a
  local file or an archive, is hashed while written. Manifests fetched by digest must hash to
  that digest; manifests fetched by tag are checked against the digest the registry reports.
  Layer and config downloads are checked against the digest and the size in their manifest.
  `enclave verify` re-hashes everything on demand, and `extract` verifies on the way out.
- **Path traversal.** Digests are parsed into a type that only admits `sha256:` followed by
  64 lowercase hex digits, and blob paths are built from that type alone. Archive members go
  through an allow-list. File and chart names are validated when added and again when
  extracted or served, because a loaded archive supplies its own `index.json`.
- **Read-only serving.** Both servers answer only `GET` and `HEAD`; every other method gets
  `405`. They open the store without creating or writing anything, so it can be mounted
  read-only.
- **Credentials.** They come from the Docker client configuration: a credential helper
  (`credHelpers` for the registry, else `credsStore`) is asked first, then the `auths` entry.
  A helper is a program found on `PATH` as `docker-credential-<name>`, never a path from the
  file; it is run only when a registry asks for credentials, once per registry, and what it
  prints is not repeated in errors beyond the first line of a failure message. An identity
  token is exchanged at the token endpoint with the OAuth2 refresh-token grant. The types
  holding credentials print as `<redacted>`, the authorization header is marked
  sensitive, a credential is sent to the registry it belongs to or the token endpoint that
  registry names, and that endpoint must be HTTPS unless the registry itself was reached with
  `--plain-http`. URLs are stripped of user information and query strings before they appear
  in an error message.
- **Transport.** HTTPS with certificate verification is the default for everything fetched.
  Trust anchors are the web PKI roots compiled into the binary plus the operating system's
  certificate store (or the file `SSL_CERT_FILE` names), which is how a site's private
  authority is trusted. Plain HTTP must be asked for per command or per manifest item.
- **Bounded parsing.** Documents that arrive from outside and are parsed in memory —
  manifests, image configs, token responses, tag lists, chart repository indexes, `Chart.yaml`,
  and the index inside an archive — are read with a size limit. Blobs are streamed to disk
  and never held in memory. YAML is read by a parser written in safe Rust (serde-saphyr)
  with limits on events, nodes, nesting depth and alias expansion, so a small document cannot
  expand into a large one.
- **Running helm.** `--add-images` runs `helm template` on the chart archive. That renders
  templates and does not contact a cluster; it has a time limit, and its failure only reduces
  what is discovered.
- **TLS on the servers.** With a certificate and key, the servers speak HTTPS through
  rustls, on the same `ring` provider the client uses, so the binary stays static. The files
  are read again every minute and a failed read keeps the certificate already served, because
  a certificate manager renews by replacing the files under a running server.
- **Client certificates.** With `--client-ca`, the TLS configuration requires a client
  certificate that chains to one of the given authorities (rustls's WebPKI client verifier),
  with the client-authentication purpose when the certificate lists its purposes. Revocation
  is checked against `--client-crl` for the client's own certificate; a client whose issuer
  has no list in the file is not refused for that alone. The authorities and lists are read
  again with the server certificate, every minute. Refusal happens in the handshake, so a
  refused client never reaches the HTTP handlers.

- **Signature verification.** Optional, with a policy; see Verification above. It refuses
  rather than warns, and a refused image or chart is never recorded.

What it does not do: authenticate clients of the servers unless given a client CA, verify signatures unless given a
policy, or protect against someone with write access to the store directory.

## Architectures

Nothing in the tool is chosen from the machine it runs on. There is no default platform: an
image keeps every platform of its index unless a filter is given, a filter is compared with
what the index says and never with the host, and `list` reports what is stored. Sizes and
offsets are 64-bit throughout, and digests are computed over bytes, so a store, an archive
and every digest are identical whichever architecture produced them. The tests that cover
platform selection run on both x86_64 and ARM64 in CI, and one of them deliberately handles
an image for the architecture the test is not running on.

The `Dockerfile` is the single definition of the static build. Its build stage compiles on
the target platform's own toolchain (Alpine's Rust image, where the default target is musl and
linking is static), natively in CI and under emulation when a developer builds the other
architecture locally. The release binaries, the container image and `hack/build-static.sh`
all come from that stage.

## Code layout

| Module | Role |
| --- | --- |
| `digest`, `oci`, `reference` | Digests, manifest and descriptor types, reference parsing |
| `store` | The image layout: blobs, index entries, closure, garbage collection, verify |
| `credentials`, `registry_client` | Docker configuration credentials; the distribution API client |
| `image`, `chart`, `file` | Adding each kind of content |
| `manifest` | The content manifest and `sync` |
| `archive` | `save` and `load` |
| `serve` | The registry and file servers |
| `referrers` | Finding, storing and listing what refers to an image |
| `verify` | Verification policies for images and charts: key and keyless signature checks |
| `extract`, `unpack`, `copy` | Writing files and charts back out; unpacking an image; pushing to another registry |
| `main` | The command line |
