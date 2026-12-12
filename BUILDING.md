# Building and verifying releases

## Build

Go (the version in `go.mod` or later), no C toolchain:

```sh
go vet ./... && go test ./...      # no network: services answer in-process
scripts/build.sh 0.3.0             # dist/ for linux amd64/arm64/armv7, darwin, windows, freebsd + checksums.txt
```

`build.sh` builds with `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags "-s -w -X main.version=<version>"`. The
binary depends only on the source and the Go version: not on the path of your checkout, your commit or your
machine.

Without a release version (`build.sh` with no argument, outside an exact `vX.Y.Z` tag, or a plain `go build`) the
binary calls itself `0.0.0-dev`. It works the same; the service counts its runs as a development build, apart from
releases, and any release is newer than it.

## Reproduce a release

1. Download the release's `checksums.txt`, `checksums.txt.sig` and one binary from
   `https://exitdial.com/dl/<version>/`.
2. Read the Go version it was built with: `go version exitdial-linux-amd64`.
3. Check out the tag `v<version>` of this repository, install that Go version, and run
   `scripts/build.sh <version>`.
4. Compare: `sha256sum dist/exitdial-linux-amd64` must equal the line in the downloaded `checksums.txt`.

## Verify a release signature

The release public key is `RELEASE_PUBKEY` in `install.sh` (and `ReleaseKey` in
`internal/update/update.go`); a backup key sits next to each. With OpenSSL 1.1.1 or later:

```sh
printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "<RELEASE_PUBKEY>" >release.pem
openssl pkeyutl -verify -pubin -inkey release.pem -rawin -in checksums.txt -sigfile checksums.txt.sig
sha256sum -c --ignore-missing checksums.txt
```

`install.sh` and the agent's self-update do the same before anything runs.

## Container image

```sh
docker buildx build -f packaging/docker/Dockerfile --build-arg VERSION=0.3.0 -t exitdial:local .
```

The Dockerfile uses the same build flags as `build.sh` (a test keeps them in step). The published image,
`ghcr.io/exitdial/exitdial`, is built from the release tag and holds the release binary byte for byte: the workflow
`release-image` compares it with the signed `checksums.txt` for every platform before it adds a tag
(`packaging/README.md`, «The published image»).
