# Roadmap

Where enclave is heading. This is a direction, not a schedule: items have no dates, the order
within a section is rough priority, and plans change as people use the tool. To suggest
something, or to say that an item matters to you, open an issue.

## Next

Nothing at the moment. Items move here from Later when work on them starts.

## Later

Nothing at the moment.

## Towards 1.0

What 1.0 will promise is written down in [docs/compatibility.md](docs/compatibility.md). To get
there:

- A content manifest at `v1`, after the `v1alpha1` format has seen real use.
- A verification policy at `v1`, on the same terms.
- Kinds of item a release does not know are refused rather than treated as images, so that an
  older release cannot misread a store written by a newer one.
- Tests that read stores and archives written by earlier releases, so that the promise is
  checked on every change.

## Not planned

- **Writing through the servers.** `serve registry` and `serve files` stay read-only; content
  enters the store through the command line and archives.
- **A pull-through cache or general-purpose registry.** enclave prepares content where there
  is a network and serves it where there is none.
- **Docker schema 1 manifests.** Registries have long stopped serving them.

Everything enclave does today, and its current limits, are described in the
[README](README.md).
