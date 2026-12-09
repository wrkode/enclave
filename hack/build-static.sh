#!/bin/sh
# Builds static Linux binaries with the Dockerfile's build stage, one per architecture.
# Usage: hack/build-static.sh [amd64|arm64]...   (default: this machine's architecture)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=${ENCLAVE_DIST:-$root/dist}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)

if [ $# -eq 0 ]; then
  case $(uname -m) in
    x86_64 | amd64) set -- amd64 ;;
    aarch64 | arm64) set -- arm64 ;;
    *)
      echo "unsupported machine $(uname -m): name amd64 or arm64" >&2
      exit 1
      ;;
  esac
fi

mkdir -p "$out"
for arch in "$@"; do
  case $arch in
    amd64 | arm64) ;;
    *)
      echo "unknown architecture $arch: use amd64 or arm64" >&2
      exit 1
      ;;
  esac
  stage=$(mktemp -d)
  # Another architecture than this machine's is built under emulation, which is slower.
  docker build --platform "linux/$arch" --target binary --output "type=local,dest=$stage" "$root"
  mv "$stage/enclave" "$out/enclave-$version-linux-$arch"
  rmdir "$stage"
  echo "built $out/enclave-$version-linux-$arch"
done

# The checksum file covers every binary in the directory, whichever run produced it.
cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum enclave-*-linux-* >SHA256SUMS
else
  shasum -a 256 enclave-*-linux-* >SHA256SUMS
fi
