# Build with research/awg-inputs-20261114 as context (the archived CLI source).
FROM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS daemon
WORKDIR /src
ADD --checksum=sha256:e33d8a62928222592df23b75356d79e0ea6b590943cbe3a4cfcdf9c357bb416e \
    https://codeload.github.com/amnezia-vpn/amneziawg-go/tar.gz/08fe3d33bbb116be09a6183d02609311b8b0c9e8 /tmp/awg-go.tar.gz
RUN --network=none tar -xzf /tmp/awg-go.tar.gz --strip-components=1
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN go mod download && go mod verify
RUN --network=none go build -trimpath -buildvcs=false -mod=readonly -o /amneziawg-go .

FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89 AS base
FROM base AS tools
RUN apk add --no-cache gcc make musl-dev linux-headers
WORKDIR /src
COPY amneziawg-tools-ee0f0a9.tar /tmp/tools.tar
RUN --network=none echo '148462bc33626e056f717a1ada51902c32ebc85e10f18a0920b50b37e50beb1d  /tmp/tools.tar' | sha256sum -c - \
    && tar -xf /tmp/tools.tar && make -C src -j2 wg

FROM base
LABEL org.opencontainers.image.version="3.1.20261116" \
      org.opencontainers.image.revision="08fe3d33bbb116be09a6183d02609311b8b0c9e8" \
      org.opencontainers.image.source="https://github.com/amnezia-vpn/amneziawg-go" \
      org.rogue.awg.tools.revision="ee0f0a9aa34ff0a0da4b3433b9512781cfe02843"
COPY --from=daemon /amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=tools /src/src/wg /usr/local/bin/awg
RUN --network=none amneziawg-go --version && awg --version && command -v ip
