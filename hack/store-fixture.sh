#!/bin/bash
# Writes a small store and its archive with a given enclave binary, for the tests that check
# that stores and archives written by earlier releases still work
# (tests/older_stores.rs). Run it with the binary of each new release.
#
# Usage: hack/store-fixture.sh <enclave binary> [out dir]
#   The out dir defaults to tests/fixtures/stores/<version>.
#
# Needs crane, cosign, helm and python3. Everything is served from loopback ports; the cosign
# key is made for the run, only its public half is kept, and nothing is written to a public
# transparency log.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
binary=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
version=$("$binary" --version | awk '{print $2}')
out=${2:-$root/tests/fixtures/stores/$version}
registry_port=${FIXTURE_REGISTRY_PORT:-5077}
repo_port=${FIXTURE_REPO_PORT:-8077}
registry=127.0.0.1:$registry_port

if [ -e "$out" ]; then
  echo "$out already exists; remove it first" >&2
  exit 1
fi

work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT

crane registry serve --address "$registry" >"$work/registry.log" 2>&1 &
pids+=($!)
mkdir -p "$work/repo"
(cd "$work/repo" && exec python3 -I -m http.server "$repo_port" --bind 127.0.0.1) \
  >"$work/repo.log" 2>&1 &
pids+=($!)
sleep 1

# Two tiny images, each one layer on an empty base: one a two-platform index, one a single
# manifest.
layer() {
  mkdir -p "$work/layer-$1"
  printf '%s\n' "$1" >"$work/layer-$1/$1.txt"
  tar -cf "$work/layer-$1.tar" -C "$work/layer-$1" "$1.txt"
}
layer amd64
layer arm64
layer app
for arch in amd64 arm64; do
  crane append -f "$work/layer-$arch.tar" -t "$registry/fixture/multi:$arch" --insecure \
    --oci-empty-base >/dev/null
  crane mutate --insecure --set-platform "linux/$arch" "$registry/fixture/multi:$arch" >/dev/null
done
crane index append --insecure -t "$registry/fixture/multi:1.0" \
  -m "$registry/fixture/multi:amd64" -m "$registry/fixture/multi:arm64" >/dev/null
crane append -f "$work/layer-app.tar" -t "$registry/fixture/app:1.0" --insecure >/dev/null

# The index is signed the way cosign 3 signs, as a bundle referrer; the single image the
# older way, as a signature under its `.sig` tag.
(cd "$work" && COSIGN_PASSWORD='' cosign generate-key-pair >/dev/null 2>&1)
multi=$(crane digest --insecure "$registry/fixture/multi:1.0")
app=$(crane digest --insecure "$registry/fixture/app:1.0")
COSIGN_PASSWORD='' cosign sign --key "$work/cosign.key" --tlog-upload=false \
  --use-signing-config=false --allow-insecure-registry -y \
  "$registry/fixture/multi@$multi" >/dev/null 2>&1
COSIGN_PASSWORD='' cosign sign --key "$work/cosign.key" --tlog-upload=false \
  --use-signing-config=false --new-bundle-format=false --allow-insecure-registry -y \
  "$registry/fixture/app@$app" >/dev/null 2>&1

# Two tiny charts: one in a registry, one in a classic repository.
chart() {
  mkdir -p "$work/$1/templates"
  printf 'apiVersion: v2\nname: %s\nversion: %s\n' "$1" "$2" >"$work/$1/Chart.yaml"
  printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %s\n' "$1" \
    >"$work/$1/templates/configmap.yaml"
  helm package "$work/$1" -d "$work" >/dev/null
}
chart registry-chart 1.0.0
chart classic-chart 2.0.0
helm push "$work/registry-chart-1.0.0.tgz" "oci://$registry/charts" --plain-http >/dev/null 2>&1
cp "$work/classic-chart-2.0.0.tgz" "$work/repo/"
helm repo index "$work/repo" --url "http://127.0.0.1:$repo_port"

printf 'hello from enclave %s\n' "$version" >"$work/hello.txt"

store=$work/store
run() { "$binary" --store "$store" "$@" >/dev/null; }
run add image "$registry/fixture/multi:1.0" --platform linux/arm64 --plain-http
run add image "$registry/fixture/app:1.0" --plain-http
run add chart registry-chart --repo "oci://$registry/charts" --plain-http
run add chart classic-chart --repo "http://127.0.0.1:$repo_port" --plain-http
run add file "$work/hello.txt"
"$binary" --store "$store" verify >/dev/null
run save -o "$work/store.tar.zst"

mkdir -p "$out"
rm -rf "$store/tmp"
cp -R "$store" "$out/store"
cp "$work/store.tar.zst" "$work/cosign.pub" "$out/"
echo "wrote the store and archive of enclave $version to $out"
