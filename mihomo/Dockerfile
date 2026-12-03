FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS patched-source

ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=https://proxy.golang.org
WORKDIR /src
RUN curl --fail --silent --show-error --location --retry 3 \
      https://codeload.github.com/MetaCubeX/mihomo/tar.gz/0455d0d28c4526937380505153e65a843d8612e8 \
      -o /tmp/mihomo.tar.gz \
    && printf '%s  %s\n' db0cc4145fe4024e9c2386bd4768bf23a69c8789610d56d7243819e2f77c0cfe /tmp/mihomo.tar.gz | sha256sum -c - \
    && tar -xzf /tmp/mihomo.tar.gz --strip-components=1 \
    && rm /tmp/mihomo.tar.gz
COPY patches/0001-farm-traffic.patch /tmp/farm-traffic.patch
COPY patches/0002-farm-socks5-policy.patch /tmp/farm-socks5-policy.patch
RUN git apply --whitespace=error /tmp/farm-traffic.patch \
    && git apply --recount --whitespace=error /tmp/farm-socks5-policy.patch \
    && cp go.sum /tmp/upstream.go.sum \
    && go mod vendor \
    && cmp go.sum /tmp/upstream.go.sum \
    && go mod verify

FROM scratch AS corresponding-source
COPY --from=patched-source /src/ /mihomo/
COPY Dockerfile bootstrap.sh BUILD.md .dockerignore /farm/
COPY patches/ /farm/patches/

FROM patched-source AS mihomo-test
RUN --network=none go test -mod=vendor -tags with_gvisor -count=1 ./tunnel/statistic ./hub/route ./adapter/outbound ./transport/socks5

FROM patched-source AS mihomo-build
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN --network=none GOOS="$TARGETOS" GOARCH="$TARGETARCH" GOARM="${TARGETVARIANT#v}" \
    go build -mod=vendor -buildvcs=false -tags with_gvisor -trimpath \
    -ldflags "-X github.com/metacubex/mihomo/constant.Version=v1.19.34 -X github.com/metacubex/mihomo/constant.BuildTime=Farm-TF21-socks5-v2 -w -s -buildid=" \
    -o /out/mihomo .

FROM docker.io/metacubex/mihomo:v1.19.34@sha256:4c2495d705f152897a58eac410350f243835fd01ce2fe44949a571faa824d532

LABEL org.opencontainers.image.revision="0455d0d28c4526937380505153e65a843d8612e8" \
      org.opencontainers.image.description="Mihomo v1.19.34 with Farm traffic and SOCKS5 policy patches" \
      org.opencontainers.image.licenses="GPL-3.0-only"

COPY --from=mihomo-build --chmod=0755 /out/mihomo /mihomo
COPY --from=patched-source /src/LICENSE /usr/share/licenses/mihomo/LICENSE
COPY BUILD.md /usr/share/licenses/mihomo/BUILD.md

COPY --chown=10001:10001 --chmod=0700 bootstrap.sh /usr/local/bin/farm-mihomo
RUN mkdir -p /run/mihomo && touch /run/mihomo/writer.lock && chown -R 10001:10001 /run/mihomo && chmod 0700 /run/mihomo && chmod 0600 /run/mihomo/writer.lock

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/farm-mihomo"]
