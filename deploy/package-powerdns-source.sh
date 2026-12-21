#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
output=$(realpath -m "${1:?Usage: package-powerdns-source.sh OUTPUT_DIRECTORY}")
version=5.4.9
revision=7a3f05221f9fccdaa70fd1c495653841c7977f55
builder_revision=f2c8c68dccb142152d8e2120b29e597e24222ddc
base=powerdns/pdns-recursor-54@sha256:6c79f7d1677454b68add3d12ba8d5dfe5005c474010632f2d392eb9bfaf9f34e
platform_digest=sha256:1f107c41fb633b931b193ba03f743937a60b8b7b903926c55a3a6a10d17c14b6
tarball=pdns-recursor-$version.tar.xz
name=pdns-recursor-$version-corresponding-source
grep -Fxq "FROM $base" "$root/dns-engine/Containerfile" ||
    { echo 'Update PowerDNS source pins for the new base image.' >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bundle=$work/$name
mkdir -p "$bundle/.cargo" "$output"

curl --fail --silent --show-error --location --retry 3 \
    "https://downloads.powerdns.com/releases/$tarball" --output "$bundle/$tarball"
(cd "$bundle" && printf '%s  %s\n' '66feabd86e32d5fb38e50664e79942f64badeb7232d7dec5bc3da268b4e381ff' "$tarball" | sha256sum --check)

git -c advice.detachedHead=false clone --quiet --depth 1 --branch "rec-$version" --recurse-submodules --shallow-submodules \
    https://github.com/PowerDNS/pdns.git "$bundle/pdns"
test "$(git -C "$bundle/pdns" rev-parse HEAD)" = "$revision"
test "$(git -C "$bundle/pdns/builder" rev-parse HEAD)" = "$builder_revision"

# Keep the upstream Dockerfile's required Git metadata and locked Rust sources.
tar -xJf "$bundle/$tarball" -C "$work"
rust=$work/pdns-recursor-$version/rec-rust-lib/rust
(cd "$bundle" && cargo vendor --locked --manifest-path "$rust/Cargo.toml" rust-vendor) > "$bundle/.cargo/config.toml"
cp "$root/dns-engine/licenses/PowerDNS-"* "$bundle/"
cat > "$bundle/README.txt" <<INFO
PowerDNS Recursor $version corresponding sources for Kontur DNS
PowerDNS base image: $base
linux/amd64 image: $platform_digest
PowerDNS commit: $revision
PowerDNS builder submodule commit: $builder_revision

The linux/amd64 upstream image provenance identifies this commit, the
Dockerfile-recursor recipe and the DOCKER_FAKE_RELEASE=YES build argument.
The PowerDNS executable is copied from the upstream image without changes
by Kontur DNS. The pdns directory includes that recipe and its build inputs.
The official Recursor tarball and locked Rust dependency sources are also
provided. See .cargo/config.toml for Cargo's offline source mapping.

Upstream image recipe:
  cd pdns
  docker build --platform linux/amd64 --build-arg DOCKER_FAKE_RELEASE=YES -f Dockerfile-recursor .

The recipe downloads system build dependencies. Its build environment and
package mirrors can change. This is not a bit-for-bit reproducibility claim.
See PowerDNS-COPYING and PowerDNS-NOTICE for license terms and the OpenSSL exception.
INFO
tar -czf "$work/$name.tar.gz" -C "$work" "$name"
mv "$work/$name.tar.gz" "$output/"
