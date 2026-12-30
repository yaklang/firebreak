#!/usr/bin/env bash
# Run on a native Linux builder with Node, Go, musl-tools and GNU tar.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CGO_ENABLED=1 GOWORK=off CC="${CC:-musl-gcc}" LC_ALL=C
tag=${1:?expected a release tag}
[[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.[0-9]+)?$ ]] ||
  { echo "Expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N" >&2; exit 1; }
[[ $(go env GOHOSTOS) == linux && $(go env GOOS) == linux ]]
arch=$(go env GOARCH)
[[ $arch == "$(go env GOHOSTARCH)" && ( $arch == amd64 || $arch == arm64 ) ]]
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
make frontend
flags="-s -w -X github.com/yaklang/firebreak/edge.releaseVersion=$tag -linkmode external -extldflags=-static"
go build -mod=readonly -buildvcs=false -trimpath -tags musl,minirehs_regions -ldflags "$flags" -o "$stage/firebreak-ce" ./cmd/firebreak-community
readelf -l "$stage/firebreak-ce" > "$stage/elf"
if grep -q INTERP "$stage/elf"; then echo 'Expected static ELF' >&2; exit 1; fi
go build -mod=readonly -buildvcs=false -trimpath -tags musl -ldflags "$flags" -o "$stage/firebreak-cap" ./cmd/firebreak-cap
readelf -l "$stage/firebreak-cap" > "$stage/elf-cap"
if grep -q INTERP "$stage/elf-cap"; then echo 'Expected static ELF' >&2; exit 1; fi
version=$("$stage/firebreak-ce" --version)
echo "$version"
[[ $version == "FireBreak $tag · SecVec v"* ]]
install -m 0644 scripts/release/firebreak-ce.service "$stage/"
install -m 0644 scripts/release/firebreak-cap.service "$stage/"
docs=(LICENSE README.md README.zh-CN.md firebreak-frontend/static/mark.svg
      docs/images/ce-overview.webp docs/images/ce-traps.webp
      docs/images/ce-overview-en.webp docs/images/ce-traps-en.webp)
for file in "${docs[@]}"; do
  install -D -m 0644 "$file" "$stage/$file"
done
install -m 0644 internal/geoip/data/LICENSE "$stage/DB-IP-LICENSE"
install -m 0644 firebreak-frontend/branding/OFL.txt "$stage/FONT-LICENSE"
mkdir -p dist
tar -C "$stage" --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - \
  firebreak-ce firebreak-cap firebreak-ce.service firebreak-cap.service "${docs[@]}" DB-IP-LICENSE FONT-LICENSE |
  gzip -n -6 > "dist/firebreak-ce-${tag#v}-linux-$arch.tar.gz"
