#!/bin/sh
# Runs cargo in the official Rust container, for machines without a local toolchain.
# Named volumes keep the crate cache, the toolchain components and the build output
# between runs, so nothing but Cargo.lock is written into the source tree.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
image=${ENCLAVE_RUST_IMAGE:-rust:1-bookworm}

# shellcheck disable=SC2086
exec docker run --rm \
  -v "$root":/work \
  -v enclave-cargo:/usr/local/cargo/registry \
  -v enclave-rustup:/usr/local/rustup \
  -v enclave-target:/work/target \
  -w /work \
  ${ENCLAVE_DOCKER_ARGS:-} \
  "$image" \
  sh -c 'rustup component list --installed | grep -q "^clippy" \
           || rustup component add rustfmt clippy >/dev/null 2>&1; exec cargo "$@"' cargo "$@"
