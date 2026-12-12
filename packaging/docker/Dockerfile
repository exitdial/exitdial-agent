# syntax=docker/dockerfile:1
# The checker as a container image, published as ghcr.io/exitdial/exitdial by .github/workflows/release-image.yml
# (packaging/README.md). The published image holds the released binary byte for byte: the workflow checks it.
# Build context: the checker module (checker/ here; the repository root in the public repository).
#   docker build -f packaging/docker/Dockerfile --build-arg VERSION=0.4.5 -t exitdial:0.4.5 checker
#   docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -f packaging/docker/Dockerfile ... checker
# The image holds the static binary, the CA bundle and an empty state directory: no shell, no package manager.

# the Go version of the releases (go version on a release binary); the release workflow passes the release's own
ARG GO_VERSION=1.27.1

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
# the same flags as scripts/build.sh
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
	go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" -o /out/exitdial ./cmd/exitdial && \
	mkdir -p /out/state

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/exitdial /exitdial
# the cached check plan and the anonymous install id; mount a volume to keep them across runs
COPY --from=build --chown=65532:65532 /out/state /state
ENV EXITDIAL_STATE_DIR=/state
# not root: an unprivileged numeric user (nothing in the image needs a name for it)
USER 65532:65532
VOLUME ["/state"]
# the exporter, when started with: exporter --listen 0.0.0.0:9877 (publish it as -p 127.0.0.1:9877:9877)
EXPOSE 9877
LABEL org.opencontainers.image.title="exitdial" \
	org.opencontainers.image.description="Checks which services accept this host's outbound IP address." \
	org.opencontainers.image.source="https://github.com/exitdial/exitdial-agent" \
	org.opencontainers.image.url="https://exitdial.com/docs/install#docker" \
	org.opencontainers.image.licenses="FSL-1.1-ALv2"
ENTRYPOINT ["/exitdial"]
CMD ["check"]
