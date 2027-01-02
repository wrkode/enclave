# Stores written by earlier releases

Each directory holds what one release of enclave wrote, for `tests/older_stores.rs`, which
checks that this release still lists, verifies, serves, extracts, changes and loads it:

- `store/`: a content store
- `store.tar.zst`: the same store saved as an archive
- `cosign.pub`: the public key the two images are signed with

Each store holds:
- a two-platform image added for `linux/arm64` only, signed with a cosign bundle referrer
- a single-platform image signed under its `.sig` tag
- a chart from a registry
- a chart from a classic repository
- a file

`hack/store-fixture.sh` made them, with the release's own binary, from content it makes on the
spot and serves on loopback ports. Its signing key existed only for that run, and only its
public half is kept. Nothing here comes from elsewhere. The fixtures are part of enclave and
under its licence, Apache-2.0.

Add one for each release, as `docs/releasing.md` describes. Never edit a fixture: the store is
content-addressed, and the tests are only worth something while the bytes are exactly what
that release wrote.
