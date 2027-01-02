# Compatibility

This page lists what enclave promises to keep working from one release to the next: which
interfaces are stable, what a release of each kind may change, and what is left out of the
promise.

The promise applies from version 1.0. Until then it describes the target the 0.x releases are
moving towards. [Before 1.0](#before-10) says what holds today.

## Versions

enclave follows [semantic versioning](https://semver.org/). From 1.0:

- A **patch** release (1.2.3 to 1.2.4) fixes bugs. It does not add or change any stable
  interface, except to close a security hole (see [Security fixes](#security-fixes)).
- A **minor** release (1.2 to 1.3) may add features: commands, flags, manifest and policy
  fields, annotations, JSON fields and server responses. It may deprecate something, but does
  not remove it or change what it means. It may raise the minimum supported Rust version or
  the oldest supported macOS.
- A **major** release (1.x to 2.0) may remove or change stable interfaces. Its changelog entry
  says what changed and what to do about it.

Something deprecated in 1.x keeps working for the rest of 1.x. It prints a warning when it is
used, and the changelog lists it under **Deprecated** with what to use instead.

## What is stable

### The store

The store is a directory in [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
form, version 1.0.0, as [docs/design.md](design.md#the-store) describes. Stable are:

- the layout itself: `oci-layout`, `index.json` and `blobs/sha256/`
- the annotations on the entries of `index.json`, with the meanings the design document gives
  them: `org.opencontainers.image.ref.name` and every `dev.wrkode.enclave.*` annotation
- the names of stored items, and the rules that make them (see
  [Names](design.md#names))
- the lock file `enclave.lock` in the store's root, and which commands take it

Every 1.x release reads and changes a store written by 1.0 or by any earlier 1.x release,
without converting it. A store stays readable by the OCI tools that read image layouts.

A minor release may add annotations and kinds of item. A release ignores annotations it does
not know. An entry of a kind it does not know, which a newer release wrote, is listed and
checked but not served, extracted or copied, and the release refuses to change the store while
it holds one; change such a store with the newer release.

Not stable: what is under `tmp/`, including partial downloads. A release may delete them
rather than continue them.

### The archive

The archive that `enclave save` writes is a tar stream compressed with zstd, holding the
store's layout, as [docs/design.md](design.md#the-archive) describes. Every 1.x release loads
an archive saved by 1.0 or by any earlier 1.x release.

A release refuses to load an archive that holds a kind of item it does not know, before it
writes any of the archive's blobs.

Saving an unchanged store twice with the same release gives identical bytes. Different
releases may produce different bytes for the same store, for example after an update to the
compression library; the content, and so every digest inside the archive, stays the same.

### The content manifest

A content manifest of a stable version, from `v1` onwards, keeps working in every release of
the same major version, with the same meaning. A minor release may add optional fields. Fields
a release does not know are still errors, so a manifest that uses a new field needs a release
that knows it; the changelog says which release added each field.

Today's `v1alpha1` is not yet stable: see [Before 1.0](#before-10).

### The verification policy

The verification policy follows the same rules as the content manifest: a policy of a stable
version keeps working, with the same meaning, in every release of the same major version. The
policy is at `v1alpha1` today, and is not yet stable.

A minor release may accept signatures it did not accept before, for example a new transparency
log entry format, when they meet the same rule. It does not accept a signature that a policy's
rules refuse.

### The command line

Stable are the commands, their arguments and flags, the environment variables that stand in
for flags (`ENCLAVE_STORE`, `ENCLAVE_JOBS`, `ENCLAVE_POLICY`, `ENCLAVE_HELM` and the
`ENCLAVE_TLS_*` and `ENCLAVE_CLIENT_*` variables) and their defaults, and the exit status:

| Status | Meaning |
| --- | --- |
| `0` | The command did what it was asked. |
| `1` | It failed, or some items failed, as its output says. |
| `2` | The command line was wrong: an unknown command or flag, or a missing argument. |

The output of `enclave list -o json` is stable: the fields it has keep their names and
meanings. A minor release may add fields, so a program reading it should ignore fields it does
not know.

Everything else a command prints is for people, and may change in any release: tables,
progress lines, warnings and error messages, and the help text. Scripts should read the exit
status and `list -o json` rather than parse messages.

### The servers

`enclave serve registry` answers the requests listed in
[docs/design.md](design.md#the-registry-server), under the repository names and tags given
there. `enclave serve files` serves `/`, `/index.yaml` and each stored file and chart under the
name given in [docs/design.md](design.md#the-file-server). Those requests keep working, with
the same answers, in every 1.x release. A minor release may answer more requests. The servers
stay read-only.

### Platforms

Every 1.x release comes as static Linux binaries for x86_64 and ARM64, as a container image
for both, and as macOS binaries for Apple silicon and Intel. A minor release may raise the
oldest supported macOS version, and says so in the changelog.

## What is not covered

- **The Rust library.** enclave is built as a library and a binary, but the library exists for
  the binary and its tests. It is not published, and its API may change in any release.
- **The minimum supported Rust version.** It may rise in a minor release.
- **Output for people**, as described under [The command line](#the-command-line).
- **Behaviour the documentation does not describe**, such as the order in which items are
  fetched, the default number of parallel downloads, or timings.
- **Bugs.** When a release fixes behaviour that contradicted the documentation, the documented
  behaviour wins, and the changelog says what changed.

### Security fixes

A release of any kind may refuse input it used to accept, when accepting it was a security
problem: for example an archive member, a server request or a certificate that it should
never have accepted. The changelog says what is refused now and why.

## Before 1.0

In 0.x releases, a minor release may change any interface on this page, and a patch release
only fixes bugs. The changelog lists every change to an interface under **Changed**, with what
to do about it.

What already holds:

- The store is an OCI image layout, and every release so far has read stores written by the
  releases before it. Archives carry the store's layout, so the same is true of them.
- Tests check this on every change. They keep stores and archives written by earlier releases,
  from 0.2.0 on, and check that this release can still list, verify, serve, extract, change and
  load each one.
- The content manifest and the verification policy are at `v1alpha1`. Each is expected to
  reach `v1`, which 1.0 will cover, once the format has seen real use; a `v1alpha1` file may
  need changes then. The [roadmap](../ROADMAP.md) tracks this.
