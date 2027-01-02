# Contributing to enclave

Thank you for taking the time. Bug reports, fixes, documentation and ideas are all welcome.

## Before you start

- For a bug, open an issue with the version, the platform and the commands that show it.
- For a new feature or a change in behaviour, open an issue first and describe the problem
  it solves. enclave aims to stay a small, single-binary tool, so it helps to agree on the
  shape of a change before writing much code.
- For a security problem, do not open an issue: follow [SECURITY.md](SECURITY.md).

## Building and testing

You need a stable Rust toolchain. Without one, `hack/cargo.sh` runs cargo inside the official
Rust container (see the README).

Before opening a pull request, run:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI also checks dependencies with [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) for
advisories, licences, duplicate crates and sources, using `deny.toml`. If you add or upgrade a
dependency, `cargo deny check` runs the same checks locally.

The tests start enclave's own servers on loopback ports and need no internet access. One test
runs a real `helm template` and skips itself when helm is not installed.

CI runs the same checks on x86_64 and ARM64 Linux and builds the static binary for both. enclave
must behave the same on both architectures, so avoid anything that depends on the machine it
runs on. `hack/build-static.sh amd64 arm64` builds both static binaries locally with Docker.

## Making a change

- Keep a pull request to one change. Small pull requests are reviewed faster.
- Add or update tests for what you change. Integration tests live in `tests/`, and
  `tests/common` has helpers for a local registry and store.
- Update the README and `docs/design.md` when commands, flags, the manifest format or the
  store layout change.
- Keep to [docs/compatibility.md](docs/compatibility.md): a change to a stable interface is
  listed in the changelog, and from 1.0 waits for a major release. `tests/older_stores.rs`
  checks stores and archives written by earlier releases; never edit those fixtures to make a
  change pass.
- Messages and help text are plain and calm: sentence case, no exclamation marks, and say what
  happened and what to do next.
- Code comments describe the code as it is, with the reason when it is not obvious. Change
  history belongs in commit messages, not in comments.

## Commits and sign-off

Write commit messages that say what the change does and why. A prefix such as `feat:`,
`fix:`, `docs:` or `ci:` is welcome but not required.

Sign off every commit to certify the [Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s
```

Pull requests are squash-merged once CI passes and a maintainer has reviewed them.

## Licence

enclave is licensed under Apache-2.0. By contributing, you agree that your contributions are
licensed under the same terms.
