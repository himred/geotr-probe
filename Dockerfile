# geotr-probe: the GeoTraceroute probe agent.
#
# Build (from the repository root):
#   docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 \
#       -t himred/geotr-probe:<version> -t himred/geotr-probe:latest --push .
#
# The build is reproducible: base images are pinned by digest, the binary is built
# with -trimpath and without VCS stamping, so the same source gives the same binary,
# byte for byte. See README.md, "Verify an image".

# --- build, on the architecture of the building machine (cross-compilation) ---------
FROM --platform=$BUILDPLATFORM golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
# Public key of the GeoTraceroute hub: the probe only runs tasks signed with the
# matching private key. Override it to run the probe against your own hub.
ARG HUB_PUBKEY=+rdijSxlckpPOBRT8mRfm6o68k0JHC/0SGs9aVRpB34=
ARG VERSION=0.1.3
WORKDIR /src
COPY go.mod ./
COPY proto/ proto/
COPY cmd/ cmd/
# static binary, no libc: it runs alone in a scratch image
RUN GOARM=$(echo "$TARGETVARIANT" | tr -d v) \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.hubPubKey=$HUB_PUBKEY -X main.Version=$VERSION" \
      -o /out/geotr-probe ./cmd/geotr-probe
# CAP_NET_RAW "permitted" on the binary: raw ICMP socket when the host refuses
# unprivileged ping sockets (net.ipv4.ping_group_range), without running as root.
# "+p" and not "+ep": the binary still starts when the capability is dropped
# (--cap-drop ALL), and only raises it to open the socket. This sets a file
# attribute: the content of the binary, and its sha256, do not change.
RUN apk add --no-cache libcap >/dev/null && setcap cap_net_raw=+p /out/geotr-probe && getcap /out/geotr-probe

# the binary alone, to compare it with the one of a published image:
#   docker buildx build --target bin --output type=local,dest=out .
FROM scratch AS bin
COPY --from=build /out/geotr-probe /geotr-probe

# CA certificates, to check the certificate of the hub
FROM --platform=$BUILDPLATFORM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS certs
RUN apk add --no-cache ca-certificates

# --- final image: the binary and the CA certificates, nothing else -------------------
FROM scratch
ARG VERSION=0.1.3
LABEL org.opencontainers.image.title="geotr-probe" \
      org.opencontainers.image.description="GeoTraceroute probe agent" \
      org.opencontainers.image.url="https://geotraceroute.com" \
      org.opencontainers.image.source="https://github.com/himred/geotr-probe" \
      org.opencontainers.image.version="$VERSION"
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/geotr-probe /geotr-probe
USER 65534:65534
ENTRYPOINT ["/geotr-probe"]
