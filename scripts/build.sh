#!/bin/sh
# Cross-compile exitdial into dist/ and write dist/checksums.txt.
# Usage: scripts/build.sh [version]   (default: VERSION env, else an exact release tag, else 0.0.0-dev)
# Only a release version (X.Y.Z) is a release; anything else builds as 0.0.0-dev, which the service counts apart.
set -eu

cd "$(dirname "$0")/.."
VERSION="${1:-${VERSION:-}}"
if [ -z "$VERSION" ]; then
	VERSION="$(git describe --tags --exact-match 2>/dev/null || true)"
fi
VERSION="${VERSION#v}"
case "$VERSION" in
	[0-9]*.[0-9]*.[0-9]*) ;;
	*) VERSION="0.0.0-dev" ;;
esac

rm -rf dist
mkdir -p dist

export CGO_ENABLED=0
for target in linux/amd64 linux/arm64 linux/arm/7 darwin/amd64 darwin/arm64 windows/amd64 freebsd/amd64; do
	os="${target%%/*}"
	rest="${target#*/}"
	arch="${rest%%/*}"
	arm=""
	name="$arch"
	if [ "$arch" = "arm" ]; then
		arm="${rest#*/}"
		name="armv${arm}"
	fi
	ext=""
	[ "$os" = "windows" ] && ext=".exe"
	out="dist/exitdial-${os}-${name}${ext}"
	echo "building $out"
	# -trimpath and -buildvcs=false: the binary depends on the source and the Go version only, not on the checkout's
	# path or commit, so a build from the public repository matches the release byte for byte (BUILDING.md)
	GOOS="$os" GOARCH="$arch" GOARM="$arm" go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=${VERSION}" -o "$out" ./cmd/exitdial
done

(
	cd dist
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum exitdial-* >checksums.txt
	else
		shasum -a 256 exitdial-* >checksums.txt
	fi
)
echo "done: $(wc -l <dist/checksums.txt | tr -d ' ') files in dist/ (version ${VERSION})"
