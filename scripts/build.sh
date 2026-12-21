#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
export GOOS=linux CGO_ENABLED=0
version=${GEOGATE_VERSION:-dev}
if [[ "$version" == *[[:space:]]* ]]; then
    echo "GEOGATE_VERSION must not contain whitespace" >&2
    exit 1
fi
mkdir -p dist
go mod download
go mod verify
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/geogate"; rmdir -- "$tmp"' EXIT
for arch in amd64 arm64; do
    GOARCH="$arch" go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X main.release=$version" \
        -o "dist/geogate-linux-$arch" ./server
    cp "dist/geogate-linux-$arch" "$tmp/geogate"
    tar -czf "dist/geogate-linux-$arch.tar.gz" -C "$tmp" geogate -C "$PWD/server" README.md NOTICES.txt -C "$PWD" LICENSE
done
(cd dist && sha256sum geogate-linux-{amd64,arm64}{,.tar.gz} > SHA256SUMS)
