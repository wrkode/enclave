# Roadmap

Where enclave is heading. This is a direction, not a schedule: items have no dates, the order
within a section is rough priority, and plans change as people use the tool. To suggest
something, or to say that an item matters to you, open an issue.

## Next

- **Safe concurrent writes.** A lock on the store, so that two `add` or `sync` commands
  running together wait for each other instead of one losing the other's `index.json` update.
- **Faster, resumable downloads.** Fetch several blobs at once, and resume an interrupted blob
  download instead of starting it again from zero.
- **Credential helpers.** Read credentials through `credsStore` and `credHelpers`, and support
  identity tokens, alongside the `auths` section read today.
- **Referrers on sync.** Let `sync` look up referrers for an image it already has, so that a
  signature made after the image was added is picked up without a separate `add image`.

## Later

- **Unpacking images.** `extract` writing an image's filesystem to a directory, as it already
  does for files and charts.
- **Optional verification.** Checking signatures against a key or a policy when content is
  added or loaded, for sites that want enclave to refuse what does not verify. Carrying
  signatures unverified stays the default.
- **Access control on the servers.** An optional check, such as client certificates, for
  sites that cannot rely on the network alone to decide who may read the store.
- **More referrers.** Following referrers that are themselves an index, and referrers of
  charts.
- **macOS in CI.** Building and testing on macOS so a store can be prepared on a workstation
  with a tested binary. Linux on x86_64 and ARM64 stays the primary target.

## Towards 1.0

- A content manifest at `v1`, after the `v1alpha1` format has seen real use.
- A written compatibility promise for the store, the archive and the manifest: what a 1.x
  release may and may not change.

## Not planned

- **Writing through the servers.** `serve registry` and `serve files` stay read-only; content
  enters the store through the command line and archives.
- **A pull-through cache or general-purpose registry.** enclave prepares content where there
  is a network and serves it where there is none.
- **Docker schema 1 manifests.** Registries have long stopped serving them.

Everything enclave does today, and its current limits, are described in the
[README](README.md).
